"""Funções trazidas do upstream e defeitos fechados junto (25/12/2026), contra um controlador falso."""

import copy
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiounifi.errors import AiounifiException, LoginRequired, ResponseError
from aiounifi.models.api import ApiRequest, ApiRequestV2

from src.exceptions import ControllerRefusedError, UnifiMCPError
from src.managers.client_manager import ClientManager
from src.managers.connection_manager import ConnectionManager
from src.managers.device_manager import DeviceManager
from src.managers.event_manager import EndpointNotServedError, EventManager, event_view
from src.managers.network_manager import NetworkManager, with_minimum_rate_mode
from src.managers.stats_manager import StatsManager
from src.managers.system_manager import SystemManager
from src.managers.topology import fed_ports, own_uplink_ports, unplaced_children, uplink_view
from src.utils.mac import as_mac
from src.utils.write_verification import verify_write
from src.validator_registry import UniFiValidatorRegistry

SW, AP, CAM_AP = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"
DEVICE_ID = "5f00000000000000000000c1"


def not_found(path):
    return ResponseError(f"Call https://unifi.exemplo.invalid{path} received 404 Not Found")


def make(manager, handler, *args):
    """Manager sobre uma conexão de verdade, com a rede trocada por `handler(request)`."""
    c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p")
    sent = []

    async def request(api_request, return_raw=False, site=None):
        sent.append((api_request.method, api_request.path, copy.deepcopy(api_request.data)))
        answer = handler(api_request)
        if isinstance(answer, Exception):
            raise answer
        answer = copy.deepcopy(answer)
        return {"meta": {"rc": "ok"}, "data": answer} if return_raw else answer

    c.request = request
    m = manager(c, *args)
    m.sent = sent
    return m


def event(n, **extra):
    return {
        "id": str(n), "key": "CLIENT_DISCONNECTED_WIRELESS_2", "category": "CLIENT_DEVICES", "severity": "LOW",
        "timestamp": 1766700000000 - n, "message_raw": "{CLIENT} left {WLAN} on {DEVICE}. {NOVO}",
        "parameters": {
            "CLIENT": {"id": "02:00:00:00:00:0a", "name": "Notebook", "ip": "10.0.0.9"},
            "WLAN": {"id": "w1", "name": "Loja"}, "DEVICE": {"id": AP, "name": "AP Caixa"},
        },
        **extra,
    }


class TestEventLog:
    """O log ficou só na API V2; as rotas antigas dão 404 no 10.5.67."""

    @staticmethod
    def log(total):
        rows = [event(n) for n in range(total)]

        def answer(r):
            if not r.path.startswith("/system-log/"):
                return not_found(r.path)
            a = r.data["pageNumber"] * r.data["pageSize"]
            size = r.data["pageSize"]
            return [{"data": rows[a : a + size], "total_element_count": total, "total_page_count": -(-total // size)}]

        return answer

    @pytest.mark.asyncio
    @pytest.mark.parametrize("limit,start,expected", [(50, 0, 50), (250, 0, 250), (30, 45, 30), (500, 0, 253), (10, 300, 0)])
    async def test_pages_are_joined_without_gap_or_repetition(self, limit, start, expected):
        m = make(EventManager, self.log(253))
        read = await m.read_events(limit=limit, start=start)
        assert [int(r["id"]) for r in read["rows"]] == list(range(start, start + expected))
        assert read["total"] == 253
        assert len({(s[2]["timestampFrom"], s[2]["timestampTo"]) for s in m.sent}) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cap,start,limit", [(50, 0, 253), (50, 120, 60), (99, 99, 100), (7, 0, 30)])
    async def test_a_page_shorter_than_asked_does_not_end_or_shift_the_reading(self, cap, start, limit):
        rows = [event(n) for n in range(253)]

        def answer(r):
            a = r.data["pageNumber"] * cap
            return [{"data": rows[a : a + cap], "total_element_count": 253, "total_page_count": -(-253 // cap)}]

        for pages in (True, False):
            hide = answer if pages else lambda r: [{k: v for k, v in answer(r)[0].items() if k != "total_page_count"}]
            read = await make(EventManager, hide).read_events(limit=limit, start=start)
            assert [int(r["id"]) for r in read["rows"]] == list(range(start, min(253, start + limit)))

    @pytest.mark.asyncio
    async def test_a_log_that_ignores_the_page_is_not_repeated(self):
        m = make(EventManager, lambda r: [event(n) for n in range(r.data["pageSize"])])
        read = await m.read_alarms(limit=250)
        assert len(read["rows"]) == len({r["id"] for r in read["rows"]}) == 100 and len(m.sent) == 2

    @pytest.mark.asyncio
    async def test_a_total_nobody_gave_is_unknown_not_the_page_size(self):
        m = make(EventManager, lambda r: [event(r.data["pageNumber"] * 50 + n) for n in range(r.data["pageSize"])])
        assert (await m.read_alarms(limit=50))["total"] is None

    @pytest.mark.asyncio
    async def test_one_404_does_not_turn_the_log_off(self):
        up = {"now": False}
        good = self.log(3)
        m = make(EventManager, lambda r: good(r) if up["now"] else not_found(r.path))
        with pytest.raises(EndpointNotServedError):
            await m.read_events()
        up["now"] = True
        assert len((await m.read_events())["rows"]) == 3

    @pytest.mark.asyncio
    async def test_a_filter_the_older_log_lacks_is_said(self):
        m = make(EventManager, lambda r: [] if r.path == "/stat/event" else not_found(r.path))
        with pytest.raises(ValueError, match="older event log"):
            await m.read_events(search="Caixa")

    @pytest.mark.asyncio
    async def test_windows_the_log_cannot_answer_are_refused(self):
        m = make(EventManager, self.log(1))
        for bad in ({"within": 0}, {"start": 2990, "limit": 50}):
            with pytest.raises(ValueError):
                await m.read_events(**bad)
        assert m.sent == []

    @pytest.mark.asyncio
    async def test_a_mac_and_a_type_are_sent_in_the_controllers_spelling(self):
        m = make(EventManager, self.log(1))
        await m.read_events(search="AA-BB-CC-00-00-02", event_type=" device_unreachable ")
        assert (m.sent[0][2]["searchText"], m.sent[0][2]["keys"]) == (AP, ["DEVICE_UNREACHABLE"])

    @pytest.mark.asyncio
    async def test_filters_reach_the_controller(self):
        m = make(EventManager, self.log(1))
        await m.read_events(event_type="DEVICE_UNREACHABLE", categories=["unifi_devices"], severities=["high"], search="Caixa")
        sent = m.sent[0][2]
        assert (sent["keys"], sent["categories"], sent["severities"], sent["searchText"], sent["type"]) == (
            ["DEVICE_UNREACHABLE"], ["UNIFI_DEVICES"], ["HIGH"], "Caixa", "GENERAL",
        )

    @pytest.mark.asyncio
    async def test_admin_activity_is_asked_outside_the_general_view(self):
        m = make(EventManager, self.log(1))
        await m.read_events(categories=["AUDIT"])
        assert "type" not in m.sent[0][2]

    @pytest.mark.asyncio
    async def test_a_filter_the_log_does_not_have_is_refused_not_answered_empty(self):
        m = make(EventManager, self.log(0))
        with pytest.raises(ValueError, match="UNIFI_DEVICES"):
            await m.read_events(categories=["SWITCHES"])
        with pytest.raises(ValueError, match="unifi_get_event_types"):
            await m.read_events(event_type="EVT_SW_")

    @pytest.mark.asyncio
    async def test_an_older_controller_is_read_the_old_way_and_asked_only_once(self):
        m = make(EventManager, lambda r: [{"_id": "e1", "key": "EVT_AP_Lost"}] if r.path == "/stat/event" else not_found(r.path))
        for _ in range(2):
            assert (await m.read_events(event_type="EVT_AP_Lost"))["rows"] == [{"_id": "e1", "key": "EVT_AP_Lost"}]
        assert m.sent[-1][2]["type"] == "EVT_AP_Lost"
        assert [s[1] for s in m.sent] == ["/system-log/all", "/stat/event", "/stat/event"]

    @pytest.mark.asyncio
    async def test_neither_log_served_is_not_no_events(self):
        m = make(EventManager, lambda r: not_found(r.path))
        with pytest.raises(EndpointNotServedError):
            await m.read_events()
        with pytest.raises(EndpointNotServedError):
            await m.read_alarms()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("answer", [RuntimeError("caiu"), [{"rows": []}], {"meta": {}}, ["x"], []])
    async def test_failure_or_unknown_shape_is_an_error(self, answer):
        m = make(EventManager, lambda r: answer)
        with pytest.raises((RuntimeError, UnifiMCPError)):
            await m.read_events()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("answer,expected", [([], 0), ([event(1)], 1), ([event(1), event(2)], 2)])
    async def test_alarms_come_as_a_bare_list(self, answer, expected):
        m = make(EventManager, lambda r: answer)
        read = await m.read_alarms()
        assert (len(read["rows"]), read["total"]) == (expected, expected)
        assert m.sent[0][1] == "/system-log/critical" and m.sent[0][2]["severities"] == ["HIGH", "VERY_HIGH"]

    @pytest.mark.asyncio
    async def test_event_types_are_counted_from_what_happened(self):
        rows = [event(1), event(2), event(3, key="DEVICE_UNREACHABLE", category="UNIFI_DEVICES", severity="HIGH")]
        m = make(EventManager, lambda r: [{"data": rows, "total_element_count": 3, "total_page_count": 1}])
        seen = await m.event_types()
        assert [(t["type"], t["count"]) for t in seen["types"]] == [("CLIENT_DISCONNECTED_WIRELESS_2", 2), ("DEVICE_UNREACHABLE", 1)]
        assert (seen["read"], seen["total"]) == (3, 3)

    def test_the_sentence_is_filled_in_and_an_unknown_role_stays_visible(self):
        view = event_view(event(1, parameters={**event(1)["parameters"], "DEVICES": {"devices": [{"name": "SW2"}, {"mac": "x"}]}}))
        assert view["message"] == "Notebook left Loja on AP Caixa. {NOVO}"
        assert view["client"] == {"name": "Notebook", "mac": "02:00:00:00:00:0a", "ip": "10.0.0.9"}
        assert view["device"] == {"name": "AP Caixa", "mac": AP}
        assert view["affected_devices"] == ["SW2", "unknown"]


def site_devices():
    return [
        {
            "_id": DEVICE_ID, "mac": SW, "name": "SW Rack", "type": "usw",
            "port_table": [
                {"port_idx": 1, "is_uplink": True, "port_poe": True, "poe_mode": "auto"},
                {"port_idx": 2, "port_poe": True, "poe_mode": "auto", "poe_enable": True},
                {"port_idx": 3, "port_poe": True, "poe_mode": "auto", "poe_enable": True},
                {"port_idx": 4, "port_poe": True, "poe_mode": "auto", "poe_enable": False},
                {"port_idx": 5, "port_poe": False},
                {"port_idx": 6, "port_poe": True, "poe_mode": "off"},
            ],
            "port_overrides": [],
            "lldp_table": [{"local_port_idx": 3, "chassis_id": CAM_AP.upper()}, {"local_port_idx": 4, "chassis_id": "02:00:00:00:00:99"}],
        },
        {"mac": AP, "name": "AP Caixa", "type": "uap", "uplink": {"uplink_mac": SW, "uplink_remote_port": 2}},
        {"mac": CAM_AP, "name": "AP Depósito", "type": "uap", "last_uplink": {"uplink_mac": SW}},
        {"mac": "aa:bb:cc:00:00:04", "name": "AP Sumido", "type": "uap", "last_uplink": {"uplink_mac": SW}},
    ]


class TestTopology:
    def test_each_record_completes_the_other(self):
        devices = site_devices()
        assert fed_ports(devices[0], devices) == {2: ["AP Caixa"], 3: ["AP Depósito"]}
        assert unplaced_children(devices[0], devices) == ["AP Sumido"]
        assert [uplink_view(d, devices) for d in devices] == [
            None, {"device": "SW Rack", "port": 2}, {"device": "SW Rack", "port": 3}, {"device": "SW Rack"},
        ]

    def test_the_parent_heard_on_the_uplink_port_is_not_a_child(self):
        core = {"mac": "aa:bb:cc:00:00:10", "name": "Core", "type": "usw", "port_table": []}
        leaf = {
            "mac": SW, "name": "Folha", "type": "usw", "port_table": [{"port_idx": 1, "is_uplink": True}],
            "lldp_table": [{"local_port_idx": 1, "chassis_id": core["mac"]}],
        }
        assert fed_ports(leaf, [core, leaf]) == {}
        assert uplink_view(core, [core, leaf]) is None

    def test_the_root_switch_is_not_plugged_into_its_own_access_point(self):
        root = {"mac": SW, "name": "Raiz", "type": "usw", "port_table": []}
        ap = {"mac": AP, "name": "AP", "type": "uap", "uplink": {"uplink_mac": SW}, "lldp_table": [{"local_port_idx": 1, "chassis_id": SW}]}
        assert uplink_view(root, [root, ap]) is None

    def test_a_parent_outside_unifi_and_a_mesh_link_are_named(self):
        ap = {"mac": AP, "name": "AP", "uplink": {"uplink_mac": "02:00:00:00:00:77", "type": "wire"}}
        assert uplink_view(ap, [ap]) == {"device": "not a UniFi device", "mac": "02:00:00:00:00:77"}
        mesh = {"mac": CAM_AP, "name": "Mesh", "uplink": {"uplink_mac": AP, "type": "wireless"}}
        assert uplink_view(mesh, [ap, mesh]) == {"device": "AP", "wireless": True}


class TestPortActions:
    """Mexer na porta de uplink de um site remoto derruba o site e não dá para desfazer daqui."""

    @pytest.fixture
    def manager(self, monkeypatch):
        state = site_devices()

        def answer(r):
            if r.method == "put":
                state[0].update(copy.deepcopy(r.data))
            return state if r.path == "/stat/device" else []

        m = make(DeviceManager, answer)
        monkeypatch.setattr(m, "WRITE_SETTLE_SECONDS", 0)
        m.state = state
        m.writes = lambda: [s for s in m.sent if s[0] != "get"]
        return m

    @pytest.mark.asyncio
    async def test_the_switch_uplink_is_never_changed(self, manager):
        for allow in (False, True):
            with pytest.raises(ValueError, match="uplink"):
                await manager.set_port_override(SW, 1, {"native_networkconf_id": "x"}, allow_connected_device=allow)
        with pytest.raises(ValueError, match="uplink"):
            await manager.power_cycle_port(SW, 1)
        assert manager.writes() == []

    @pytest.mark.asyncio
    async def test_the_uplink_can_still_be_named(self, manager):
        assert (await manager.set_port_override(SW, 1, {"name": "Fibra"}))["applied"] == {"name": "Fibra"}

    @pytest.mark.asyncio
    async def test_a_port_feeding_a_device_needs_a_decision(self, manager):
        with pytest.raises(ValueError, match="AP Depósito.*allow_connected_device"):
            await manager.set_port_override(SW, 3, {"poe_mode": "off"})
        assert manager.writes() == []
        result = await manager.set_port_override(SW, 3, {"poe_mode": "off"}, allow_connected_device=True)
        assert result["applied"] == {"poe_mode": "off"}

    @pytest.mark.asyncio
    async def test_an_ordinary_port_is_changed_as_before(self, manager):
        manager.state.pop()  # sem o AP cuja porta ninguém sabe
        assert (await manager.set_port_override(SW, 4, {"poe_mode": "off"}))["applied"] == {"poe_mode": "off"}

    @pytest.mark.asyncio
    async def test_a_device_on_an_unknown_port_may_be_on_this_one(self, manager):
        with pytest.raises(ValueError, match="AP Sumido.*allow_connected_device"):
            await manager.set_port_override(SW, 4, {"poe_mode": "off"})
        assert manager.writes() == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "settings",
        [
            {"port_idx": 1, "enable": False}, {"port_idx": 1, "name": "x"}, {"op_mode": "aggregate", "aggregate_num_ports": 2},
            {"aggregate_members": [4, 1]}, {"op_mode": "mirror", "mirror_port_idx": 1}, {"lag_idx": 1},
        ],
    )
    async def test_settings_cannot_carry_the_change_to_another_port(self, manager, settings):
        with pytest.raises(ValueError, match="Nothing was changed"):
            await manager.set_port_override(SW, 4, settings, allow_connected_device=True)
        assert manager.writes() == []

    @staticmethod
    def without_mark(switch):
        for port in switch["port_table"]:
            port.pop("is_uplink", None)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "record",
        [
            {"uplink": {"port_idx": 1}},  # desligado: só o registro de uplink sabe
            {"last_uplink": {"port_idx": 1}},
            {"uplink": {"uplink_mac": "aa:bb:cc:00:00:77"}, "lldp_table": [{"local_port_idx": 1, "chassis_id": "aa:bb:cc:00:00:77"}]},
            {"uplink": {"port_idx": 2}, "port_overrides": [{"port_idx": 2, "op_mode": "aggregate", "aggregate_members": [1, 2]}]},
            {"uplink": {"port_idx": 2}, "port_overrides": [{"port_idx": 1, "op_mode": "aggregate", "aggregate_num_ports": 2}]},
            {"uplink": {"port_idx": 3}, "port_overrides": [{"port_idx": 2, "aggregated_by": 1}, {"port_idx": 3, "aggregated_by": 1}]},
        ],
    )
    async def test_the_uplink_is_known_by_other_records_too(self, manager, record):
        self.without_mark(manager.state[0])
        manager.state[0].update(record)
        for call in (manager.set_port_override(SW, 1, {"enable": False}, allow_connected_device=True), manager.power_cycle_port(SW, 1)):
            with pytest.raises(ValueError, match="is the uplink"):
                await call
        assert manager.writes() == []

    @pytest.mark.asyncio
    async def test_every_member_of_an_aggregated_uplink_is_the_uplink(self, manager):
        """O caso real: a 47 vem marcada, a 48 só diz que é agregada pela 47."""
        manager.state[0]["port_table"][0].update({"aggregate_members": [1, 4], "aggregated_by": False})
        manager.state[0]["port_table"][3]["aggregated_by"] = 1
        assert own_uplink_ports(manager.state[0]) == [1, 4]
        with pytest.raises(ValueError, match="is the uplink"):
            await manager.power_cycle_port(SW, 4)

    @pytest.mark.asyncio
    async def test_both_ends_of_an_aggregated_link_are_guarded(self, manager):
        """O switch de baixo registra uma porta só; desligar a outra também mexe no enlace dele."""
        manager.state[0]["port_table"][3]["aggregated_by"] = 2
        with pytest.raises(ValueError, match="feeds AP Caixa"):
            await manager.set_port_override(SW, 4, {"enable": False})
        with pytest.raises(ValueError, match="op_mode"):
            await manager.set_port_override(SW, 2, {"op_mode": "switch"}, allow_connected_device=True)
        assert manager.writes() == []

    @pytest.mark.asyncio
    async def test_an_unknown_uplink_is_not_no_uplink(self, manager):
        self.without_mark(manager.state[0])
        manager.state[0]["uplink"] = {"port_idx": 0}  # porta que o switch não tem
        for call in (manager.set_port_override(SW, 4, {"enable": False}, allow_connected_device=True), manager.power_cycle_port(SW, 4)):
            with pytest.raises(ValueError, match="does not say which port"):
                await call
        assert (await manager.set_port_override(SW, 4, {"name": "Caixa"}))["applied"] == {"name": "Caixa"}

    @pytest.mark.asyncio
    async def test_the_uplink_is_checked_on_what_the_switch_says_now(self, manager):
        await manager.get_devices()
        manager.state[0]["port_table"][0]["is_uplink"] = False
        manager.state[0]["port_table"][3]["is_uplink"] = True
        with pytest.raises(ValueError, match="is the uplink"):
            await manager.power_cycle_port(SW, 4)

    @pytest.mark.asyncio
    async def test_force_provision_command(self, manager):
        assert await manager.force_provision(SW.upper())
        assert manager.writes() == [("post", "/cmd/devmgr", {"mac": SW, "cmd": "force-provision"})]

    @pytest.mark.asyncio
    async def test_power_cycle_sends_the_port_and_says_what_restarts(self, manager):
        result = await manager.power_cycle_port("SW Rack", 2)
        assert result == {"accepted": True, "port_idx": 2, "restarted": ["AP Caixa"], "maybe_restarted": ["AP Sumido"], "was_powering": True}
        assert manager.writes() == [("post", "/cmd/devmgr", {"mac": SW, "cmd": "power-cycle", "port_idx": 2})]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("port,reason", [(5, "does not supply PoE"), (6, "turned off"), (9, "no port 9")])
    async def test_no_power_to_cycle_is_refused(self, manager, port, reason):
        with pytest.raises(ValueError, match=reason):
            await manager.power_cycle_port(SW, port)
        assert manager.writes() == []


class TestMacSpelling:
    @pytest.mark.parametrize("typed", ["AA-BB-CC-00-00-02", "aabb.cc00.0002", "AABBCC000002", " aa:bb:cc:00:00:02 "])
    def test_every_usual_spelling(self, typed):
        assert as_mac(typed) == AP

    @pytest.mark.parametrize("other", ["AP Caixa", DEVICE_ID, "aa:bb-cc:00:00:02", ""])
    def test_anything_else_is_left_alone(self, other):
        assert as_mac(other) == other

    @pytest.mark.asyncio
    async def test_lookup_and_commands_use_the_controllers_spelling(self):
        m = make(ClientManager, lambda r: [{"mac": AP, "_id": "1"}] if r.method == "get" else [])
        assert (await m.get_client_details("AA-BB-CC-00-00-02")).mac == AP
        assert await m.block_client("AA-BB-CC-00-00-02")
        assert m.sent[-1][2] == {"mac": AP, "cmd": "block-sta"}


class TestFailureIsNotEmpty:
    """Controlador fora virava "zero clientes" ou "sem tráfego" com success=true."""

    @pytest.mark.asyncio
    async def test_reads_raise(self):
        down = lambda r: RuntimeError("controlador fora")  # noqa: E731
        clients, system = make(ClientManager, down), make(SystemManager, down)
        stats = make(StatsManager, down, clients)
        for call in (
            clients.get_clients(), clients.get_all_clients(), clients.get_client_details(AP), system.get_system_info(),
            system.get_health_check(), stats.get_client_stats(AP), stats.get_network_stats(), stats.get_site_series(),
        ):
            with pytest.raises(RuntimeError, match="controlador fora"):
                await call

    @pytest.mark.asyncio
    async def test_a_failed_report_keeps_the_live_half_and_names_the_missing_one(self):
        m = make(StatsManager, lambda r: site_devices() if r.path == "/stat/device" else RuntimeError("relatório fora"), MagicMock())
        aps = await m.get_ap_stats()
        assert len(aps) == 3 and all(a["series"] is None and "relatório fora" in a["series_error"] for a in aps)
        one = await m.get_device_stats(AP)
        assert one["snapshot"]["mac"] == AP and one["series"] is None and "relatório fora" in one["series_error"]

    def test_the_switch_reports_its_poe_total(self):
        snapshot = StatsManager._device_snapshot({**site_devices()[0], "total_used_power": "11.4", "total_max_power": 60})
        assert (snapshot["poe_used_w"], snapshot["poe_budget_w"]) == (11.4, 60.0)


class TestNewReads:
    @pytest.mark.asyncio
    async def test_sessions_ask_in_seconds_and_name_the_access_point(self):
        row = {"mac": "02:00:00:00:00:0a", "hostname": "Notebook", "ap_mac": AP, "assoc_time": 1766700000, "duration": 90, "roaming_sessions": [1, 2]}
        m = make(StatsManager, lambda r: [row] if r.path == "/stat/session" else site_devices(), MagicMock())
        (session,) = await m.get_client_sessions("02-00-00-00-00-0A", duration_hours=2)
        sent = m.sent[0][2]
        assert sent["end"] - sent["start"] == 7200 and sent["end"] < 10**11 and sent["mac"] == "02:00:00:00:00:0a"
        assert (session["client"], session["connected_to"], session["minutes"], session["roams"]) == ("Notebook", "AP Caixa", 1.5, 2)

    @pytest.mark.asyncio
    async def test_anomalies_outside_the_window_are_left_out(self):
        import time

        now = time.time() * 1000
        rows = [
            {"anomaly": "USER_DNS_TIMEOUT", "mac": "02:00:00:00:00:0a", "timestamps": [now - 1000, now - 2000, now - 90 * 3600_000]},
            {"anomaly": "AP_HIGH_UTILISATION", "mac": AP, "timestamps": [now - 5000]},
            {"anomaly": "USER_IP_TIMEOUT", "mac": AP, "timestamps": [now - 90 * 3600_000]},
        ]
        clients = MagicMock(get_all_clients=AsyncMock(return_value=[{"mac": "02:00:00:00:00:0a", "hostname": "Notebook"}]))
        m = make(StatsManager, lambda r: rows if r.path == "/stat/anomalies" else site_devices(), clients)
        found = await m.get_wifi_anomalies(24)
        assert [(a["problem"], a["name"], a["times"]) for a in found] == [("USER_DNS_TIMEOUT", "Notebook", 2), ("AP_HIGH_UTILISATION", "AP Caixa", 1)]

    @pytest.mark.asyncio
    async def test_backups_come_newest_first(self):
        rows = [{"datetime": "2026-12-14T00:30:00Z", "size": 2**20}, {"datetime": "2026-12-21T00:30:00Z", "size": 2**21}]
        backups = await make(SystemManager, lambda r: rows).list_backups()
        assert [(b["created"][:10], b["size_mb"]) for b in backups] == [("2026-12-21", 2.0), ("2026-12-14", 1.0)]


class TestWritesThatDidNotTakeEffect:
    def test_a_minimum_rate_turns_on_what_it_depends_on(self):
        assert with_minimum_rate_mode({"minrate_ng_data_rate_kbps": 12000}) == {
            "minrate_ng_data_rate_kbps": 12000, "minrate_ng_enabled": True, "minrate_setting_preference": "manual",
        }
        assert with_minimum_rate_mode({"minrate_na_data_rate_kbps": 6000, "minrate_na_enabled": False})["minrate_na_enabled"] is False
        assert with_minimum_rate_mode({"name": "Loja"}) == {"name": "Loja"}

    def test_a_vlan_only_network_needs_its_vlan(self):
        assert UniFiValidatorRegistry.validate("network", {"name": "CFTV", "purpose": "vlan-only"})[0] is False
        assert UniFiValidatorRegistry.validate("network", {"name": "CFTV", "purpose": "vlan-only", "vlan": 30})[0] is True

    def test_success_means_every_field_is_held(self):
        assert verify_write({"a": 1}, {"a": "1"})["success"] is True
        partial = verify_write({"a": 1, "b": 2}, {"a": 1})
        assert partial["success"] is False and "b" in partial["error"]
        assert verify_write({"a": 1}, None)["success"] is False
        assert verify_write({"macs": ["AA-BB-CC-00-00-02"]}, {"macs": [AP]})["success"] is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "networks,problem",
        [([], "No network"), ([("a", "10.0.0.1/24"), ("b", "10.0.0.1/16")], "more than one"), ([("a", None)], "No network")],
    )
    async def test_a_fixed_ip_the_controller_would_not_hand_out_is_refused(self, networks, problem):
        rows = [{"_id": f"5f0000000000000000000{i:03d}", "name": n, "ip_subnet": s} for i, (n, s) in enumerate(networks)]
        client = {"mac": AP, "_id": DEVICE_ID, "noted": True}
        m = make(ClientManager, lambda r: rows if r.path == "/rest/networkconf" else [client])
        with pytest.raises(ValueError, match=problem):
            await m.set_client_ip_settings(AP, fixed_ip="10.0.0.50")
        assert all(s[0] == "get" for s in m.sent)


class TestHttpErrors:
    """aiounifi devolve {} para 500 e 504: a leitura parecia vazia e a escrita, aceita."""

    @staticmethod
    async def through(status, body, api_request, content_type="application/json"):
        from aiounifi.interfaces.connectivity import Connectivity

        from src.managers import connection_manager as cm

        connectivity = Connectivity(MagicMock(url="https://unifi.exemplo.invalid:8443", site="default"))
        connectivity._request = AsyncMock(return_value=(MagicMock(status=status, content_type=content_type), body))
        cm._refuse_http_errors(connectivity)
        c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p", port=8443)
        c.controller = MagicMock(connectivity=connectivity, request=connectivity.request)
        c.ensure_connected = AsyncMock(return_value=True)
        c._unifi_os_override = False
        return await c.request(api_request, return_raw=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status,body,kind", [(500, b"<html>", "text/html"), (504, b"", ""), (500, b"{}", "application/json"), (405, b"", "")])
    async def test_an_http_error_is_raised_without_the_address(self, status, body, kind):
        for method, cls in (("get", ApiRequest), ("post", ApiRequest), ("get", ApiRequestV2), ("put", ApiRequestV2)):
            with pytest.raises(AiounifiException) as e:
                await self.through(status, body, cls(method=method, path="/stat/sta", data={}), kind)
            assert str(status) in str(e.value) and "exemplo" not in str(e.value)

    V1 = b'{"meta":{"rc":"error","msg":"api.err.IdInvalid"},"data":[]}'
    V2 = b'{"errorCode":400,"message":"api.err.IdInvalid"}'

    @pytest.mark.asyncio
    @pytest.mark.parametrize("body", [V1, V2])
    @pytest.mark.parametrize("cls", [ApiRequest, ApiRequestV2])
    async def test_the_reason_arrives_whichever_format_states_it(self, body, cls):
        for method in ("get", "post", "put"):
            with pytest.raises(ControllerRefusedError, match="IdInvalid"):
                await self.through(400, body, cls(method=method, path="/x", data={}))
            with pytest.raises(AiounifiException, match="received 500 .api.err.IdInvalid"):
                await self.through(500, body, cls(method=method, path="/x", data={}))

    @pytest.fixture
    def connected(self, monkeypatch):
        """initialize() de verdade, com a biblioteca real e só o envio HTTP trocado por `answers`."""
        from src.managers import connection_manager as cm

        answers, posts = {"": (302, b"")}, []  # a página raiz redireciona num controlador avulso

        async def send(self, method, url, *args, **kwargs):
            path = url.replace("https://unifi.exemplo.invalid:8443", "")
            posts.append((method, path))
            status, body = answers.get(path, (200, b'{"meta":{"rc":"ok"},"data":[]}'))
            if status == 401:
                raise LoginRequired(f"Call {url} received 401 Unauthorized")
            return MagicMock(status=status, content_type="application/json", headers={}), body

        monkeypatch.setattr("aiounifi.interfaces.connectivity.Connectivity._request", send)
        monkeypatch.setattr(cm.aiohttp, "ClientSession", MagicMock(return_value=MagicMock(closed=False, close=AsyncMock())))
        monkeypatch.setattr(cm.aiohttp, "TCPConnector", MagicMock())
        monkeypatch.setattr(cm, "detect_with_retry", AsyncMock(return_value=False))
        c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p", port=8443, max_retries=1, retry_delay=0)
        monkeypatch.setattr(c, "_load_site_mappings", AsyncMock())
        return c, answers, posts

    @pytest.mark.asyncio
    async def test_the_check_is_in_place_on_a_real_connection(self, connected):
        c, answers, _ = connected
        assert await c.initialize()
        answers["/api/s/default/cmd/devmgr"] = (500, b"<html>")
        with pytest.raises(AiounifiException, match="received 500"):
            await DeviceManager(c)._request("post", "/cmd/devmgr", {"cmd": "restart"}, return_raw=True)
        assert await DeviceManager(c).reboot_device(AP) is False

    @pytest.mark.asyncio
    async def test_the_answer_after_logging_in_again_is_checked_too(self, connected):
        c, answers, posts = connected
        assert await c.initialize()
        answers["/api/s/default/stat/sta"] = (401, b"")
        real_login, calls = c._login, []

        async def login():
            calls.append(1)
            answers["/api/s/default/stat/sta"] = (200, b"{}")
            await real_login()

        c._login = login
        with pytest.raises(AiounifiException, match="not answered"):
            await c.request(ApiRequest(method="get", path="/stat/sta"))
        assert calls == [1]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "status,body,rejected",
        [
            (400, b'{"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]}', True), (499, b'{"code":"MFA_AUTH_REQUIRED"}', True),
            (500, V1, False), (500, V2, False), (503, b"<html>", False), (404, b"", False),
        ],
    )
    async def test_only_a_refused_login_counts_as_a_wrong_password(self, connected, status, body, rejected):
        c, answers, posts = connected
        answers["/api/login"] = (status, body)
        assert not await c.initialize()
        assert bool(c._login_blocked_for()) is rejected
        assert sum(p[1] == "/api/login" for p in posts) == 1

    @pytest.mark.asyncio
    async def test_the_root_page_status_is_not_an_error(self, connected):
        c, answers, _ = connected
        answers[""] = (500, b"")
        assert await c.initialize()

    def test_the_resolved_address_is_hidden_as_well(self):
        c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p", port=8443)
        e = RuntimeError(
            "Error requesting data from https://unifi.exemplo.invalid:8443/api/s/x/stat/sta: Cannot connect to host "
            "unifi.exemplo.invalid:8443 ssl:False [Connect call failed ('10.1.2.3', 8443)]"
        )
        c._hide_address(e)
        assert str(e) == "Error requesting data from /api/s/x/stat/sta: Cannot connect to host the controller ssl:False"

    @pytest.mark.asyncio
    async def test_a_page_that_is_not_the_api_is_not_an_empty_answer(self):
        with pytest.raises(AiounifiException, match="not answered"):
            await self.through(200, b"<html>", ApiRequest(method="post", path="/cmd/stamgr", data={}), "text/html")
        # Uma escrita V2 pode mesmo não ter corpo.
        assert await self.through(200, b"", ApiRequestV2(method="delete", path="/trafficroutes/1"), "") == {}


class TestWhatTheToolsSayAndSend:
    @pytest.fixture
    def tool(self, monkeypatch):
        """Prepara um módulo de tools: site resolvido para `loja`, sem auto-confirmar, gerentes trocados."""

        def prepare(name, **managers):
            import importlib

            module = importlib.import_module(f"src.tools.{name}")
            monkeypatch.setattr(module, "resolve_site_context", AsyncMock(return_value=("1", "Loja", "loja")))
            if hasattr(module, "parse_permission"):
                monkeypatch.setattr(module, "parse_permission", lambda *a, **k: True)
            if hasattr(module, "should_auto_confirm"):
                monkeypatch.setattr(module, "should_auto_confirm", lambda *a: False)
            for attribute, manager in managers.items():
                monkeypatch.setattr(module, attribute, manager)
            return module

        return prepare

    @pytest.fixture
    def port_manager(self, monkeypatch):
        state = site_devices()

        def answer(r):
            if r.method == "put":
                state[0].update(copy.deepcopy(r.data))
            return state

        m = make(DeviceManager, answer)
        monkeypatch.setattr(m, "WRITE_SETTLE_SECONDS", 0)
        m.state = state
        return m

    @pytest.mark.asyncio
    async def test_the_preview_shows_the_change_and_who_is_behind_the_port(self, tool, port_manager):
        devices = tool("devices", device_manager=port_manager)
        ask = lambda port, **k: devices.manage_device("SW Rack", "set_port", port_idx=port, port_settings={"poe_mode": "off"}, **k)  # noqa: E731
        preview = await ask(3)
        text = " ".join(preview["consequences"])
        assert "AP Depósito" in text and "AP Sumido" in text and "uplink" not in text
        assert (preview["preview"]["port_idx"], preview["preview"]["port_settings"]) == (3, {"poe_mode": "off"})
        assert "is this switch's uplink" in " ".join((await ask(1))["consequences"])
        TestPortActions.without_mark(port_manager.state[0])
        port_manager._connection._invalidate_cache("devices")
        assert "may be this switch's uplink" in " ".join((await ask(3))["consequences"])
        assert all(s[0] == "get" for s in port_manager.sent)

    @pytest.mark.asyncio
    async def test_the_decision_about_a_connected_device_is_the_callers(self, tool, port_manager):
        devices = tool("devices", device_manager=port_manager)
        call = dict(port_idx=3, port_settings={"poe_mode": "off"}, confirm=True)
        refused = await devices.manage_device("SW Rack", "set_port", **call)
        assert refused["success"] is False and "AP Depósito" in refused["error"]
        assert (await devices.manage_device("SW Rack", "set_port", allow_connected_device=True, **call))["success"] is True

    @pytest.mark.asyncio
    async def test_devices_say_where_they_are_plugged_in(self, tool, port_manager):
        port_manager.state[0].update(total_used_power=11.4, total_max_power=60)
        devices = tool("devices", device_manager=port_manager)
        listed = await devices.list_devices(limit=2)
        assert (listed["count"], listed["total"], listed["devices"][1]["connected_to"]) == (2, 4, {"device": "SW Rack", "port": 2})
        detail = (await devices.get_device_details("SW Rack"))["device"]
        assert (detail["poe_used_w"], detail["poe_budget_w"], detail["children_on_unknown_port"]) == (11.4, 60, ["AP Sumido"])
        assert {p["port_idx"]: p["feeds"] for p in detail["switch_ports"] if p["feeds"]} == {2: ["AP Caixa"], 3: ["AP Depósito"]}
        assert (await devices.get_device_details(AP.upper()))["device"]["connected_to"] == {"device": "SW Rack", "port": 2}

    @pytest.mark.asyncio
    async def test_event_tools_pass_every_filter_and_the_site(self, tool):
        manager = MagicMock(
            read_events=AsyncMock(return_value={"rows": [], "total": 0}), read_alarms=AsyncMock(return_value={"rows": [], "total": 0})
        )
        events = tool("events", event_manager=manager)
        asked = dict(event_type="A", categories=["POWER"], severities=["LOW"], search="x", start=3, limit=4)
        await events.list_events(within_hours=5, **asked)
        manager.read_events.assert_awaited_once_with(within=5, site="loja", **asked)
        await events.list_alarms(include_archived=True, limit=7, within_hours=9)
        manager.read_alarms.assert_awaited_once_with(within=9, limit=7, archived=True, site="loja")

    @pytest.mark.asyncio
    async def test_a_write_the_controller_ignored_is_not_a_success(self, tool):
        stored = {"_id": DEVICE_ID, "name": "Loja", "purpose": "corporate"}
        manager = MagicMock(
            get_wlan_details=AsyncMock(return_value=stored), update_wlan=AsyncMock(return_value=True),
            get_network_details=AsyncMock(return_value=stored), update_network=AsyncMock(return_value=True),
        )
        network = tool("network", network_manager=manager)
        for call in (network.update_wlan, network.update_network):
            answer = await call(DEVICE_ID, {"name": "Outra"}, confirm=True)
            assert answer["success"] is False and "name" in answer["error"], call.__name__

    @pytest.mark.asyncio
    async def test_a_write_that_cannot_be_read_back_is_not_called_a_failed_write(self, tool):
        stored = {"_id": DEVICE_ID, "name": "Loja", "purpose": "corporate"}
        down = RuntimeError("caiu depois de gravar")
        manager = MagicMock(
            get_wlan_details=AsyncMock(side_effect=[stored, down]), update_wlan=AsyncMock(return_value=True),
            get_network_details=AsyncMock(side_effect=[stored, down]), update_network=AsyncMock(return_value=True),
        )
        network = tool("network", network_manager=manager)
        answers = [await call(DEVICE_ID, {"name": "Outra"}, confirm=True) for call in (network.update_wlan, network.update_network)]
        settings = MagicMock(get_settings=AsyncMock(side_effect=[[{"enabled": False}], down]), update_settings=AsyncMock(return_value=True))
        answers.append(await tool("system", system_manager=settings).update_snmp_settings(True, confirm=True))
        for answer in answers:
            assert (answer["success"], answer["verified"]) == (False, False) and "accepted the write" in answer["error"]

    @pytest.mark.asyncio
    async def test_a_failed_neighbour_scan_keeps_the_access_points(self, tool):
        manager = MagicMock(get_ap_stats=AsyncMock(return_value=[{"mac": AP}]), get_channel_survey=AsyncMock(side_effect=RuntimeError("fora")))
        answer = await tool("stats", stats_manager=manager).get_ap_stats(include_channel_survey=True)
        assert (answer["count"], answer["channel_survey"], answer["channel_survey_error"]) == (1, None, "fora")

    @pytest.mark.asyncio
    async def test_ap_groups_and_port_profiles_come_with_names(self, tool):
        manager = MagicMock(
            get_ap_groups=AsyncMock(return_value=[{"_id": "g1", "name": "Todos", "device_macs": [AP.upper(), "02:00:00:00:00:55"]}]),
            get_wlans=AsyncMock(return_value=[
                {"name": "Loja", "enabled": True, "ap_group_ids": ["g1"]}, {"name": "Velha", "enabled": False, "ap_group_ids": ["g1"]},
            ]),
            get_port_profiles=AsyncMock(return_value=[{"_id": "p1", "name": "Câmera", "native_networkconf_id": "n1", "tagged_networkconf_ids": ["n1", "n9"]}]),
            get_networks=AsyncMock(return_value=[{"_id": "n1", "name": "CFTV"}]),
        )
        network = tool("network", network_manager=manager, device_manager=MagicMock(get_devices=AsyncMock(return_value=site_devices())))
        (group,) = (await network.list_ap_groups())["ap_groups"]
        assert group == {"id": "g1", "name": "Todos", "access_points": ["AP Caixa", "02:00:00:00:00:55"], "wlans": ["Loja"], "disabled_wlans": ["Velha"]}
        (profile,) = (await network.list_port_profiles())["port_profiles"]
        assert (profile["native_network"], profile["tagged_networks"]) == ("CFTV", ["CFTV", "n9"])
        for read in (manager.get_ap_groups, manager.get_wlans, manager.get_port_profiles, manager.get_networks):
            read.assert_awaited_once_with(site="loja")

    @pytest.mark.asyncio
    async def test_the_session_limit_is_capped(self, tool):
        manager = MagicMock(get_client_sessions=AsyncMock(return_value=[]))
        await tool("stats", stats_manager=manager).list_client_sessions(limit=9999)
        assert manager.get_client_sessions.await_args.kwargs["limit"] == 500


class TestEveryReadNamesItsSite:
    @pytest.mark.asyncio
    async def test_the_site_reaches_every_request(self):
        """Sem `site` na chamada, a leitura iria para o site padrão com o nome de outro."""
        asked = []

        def manager(cls, *args):
            m = make(cls, lambda r: [], *args)
            real = m._connection.request

            async def request(api_request, return_raw=False, site=None):
                asked.append((api_request.path, site))
                return await real(api_request, return_raw, site)

            m._connection.request = request
            m._connection.resolve_slug = lambda s: s
            return m

        clients, network = manager(ClientManager), manager(NetworkManager)
        stats, events = manager(StatsManager, clients), manager(EventManager)
        for call in (
            stats.get_client_sessions(site="loja2"), stats.get_wifi_anomalies(site="loja2"), manager(SystemManager).list_backups(site="loja2"),
            network.get_port_profiles(site="loja2"), network.get_ap_groups(site="loja2"), events.read_alarms(site="loja2"),
        ):
            await call
        with pytest.raises(UnifiMCPError):
            await events.read_events(site="loja2")
        assert {"/stat/session", "/stat/anomalies", "/cmd/backup", "/rest/portconf", "/apgroups", "/system-log/all", "/system-log/critical"} <= {p for p, _ in asked}
        assert {s for _, s in asked} == {"loja2"}


class TestReadsBehindOtherAnswers:
    @pytest.mark.asyncio
    async def test_networks_wlans_settings_groups_and_scan_raise(self):
        down = lambda r: RuntimeError("controlador fora")  # noqa: E731
        network = make(NetworkManager, down)
        for call in (
            network.get_networks(), network.get_wlans(), network.get_ap_groups(), make(SystemManager, down).get_settings("snmp"),
            make(StatsManager, down, MagicMock()).get_channel_survey(),
        ):
            with pytest.raises(RuntimeError, match="controlador fora"):
                await call

    @pytest.mark.asyncio
    async def test_a_minimum_rate_reaches_the_controller_with_its_switches(self):
        m = make(NetworkManager, lambda r: [{"_id": DEVICE_ID, "name": "Loja"}] if r.method == "get" else [{"_id": DEVICE_ID}])
        await m.update_wlan(DEVICE_ID, {"minrate_ng_data_rate_kbps": 12000})
        await m.create_wlan({"name": "N", "security": "open", "enabled": True, "ap_group_ids": ["g"], "minrate_na_data_rate_kbps": 6000})
        update, create = [s[2] for s in m.sent if s[0] in ("put", "post")]
        assert update["minrate_ng_enabled"] is True and create["minrate_na_enabled"] is True
        assert update["minrate_setting_preference"] == create["minrate_setting_preference"] == "manual"
