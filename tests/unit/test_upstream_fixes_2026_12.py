"""Defeitos que o upstream corrigiu depois do nosso ponto de fork e que ainda existiam aqui (25/12/2026).

Cada classe reproduz um deles com um controlador falso; nada aqui fala com um UniFi de verdade.
"""

import asyncio
import copy
import logging
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiounifi.errors import LoginRequired, RequestError, Unauthorized
from aiounifi.models.api import ApiRequest

from src.managers import connection_manager as cm
from src.managers.connection_manager import ConnectionManager
from src.managers.device_manager import DeviceManager
from src.managers.firewall_manager import FirewallManager, merge_policy_update
from src.managers.routing_manager import RoutingManager
from src.utils.secrets import REDACTED, is_secret_key, redact_secrets

POLICY_ID = "5f00000000000000000000a1"
RULE_ID = "5f00000000000000000000b1"
SWITCH_ID = "5f00000000000000000000c1"


class FakeController:
    """Guarda o estado como o controlador e responde aos pedidos dos managers."""

    def __init__(self):
        self.policy = {
            "_id": POLICY_ID, "name": "Bloqueio", "enabled": True, "predefined": False, "logging": False,
            "source": {"zone_id": "z1", "matching_target": "IP", "ips": ["10.0.0.1"], "port_matching_type": "SPECIFIC", "port": "443"},
        }
        self.rule = {"_id": RULE_ID, "name": "SSH", "enabled": True, "src": "any", "dst_port": "22"}
        self.switch = {
            "_id": SWITCH_ID, "mac": "aa:bb:cc:dd:ee:ff", "name": "SW", "type": "usw",
            "port_table": [{"port_idx": n} for n in range(1, 9)],
            "port_overrides": [{"port_idx": 3, "poe_mode": "auto"}, {"port_idx": 5, "poe_mode": "auto"}],
        }
        self.sent = []

    async def request(self, api_request, return_raw=False, site=None):
        method, path, data = api_request.method, api_request.path, api_request.data
        await asyncio.sleep(0)
        if method == "get":
            rows = {"/firewall-policies": self.policy, "/rest/portforward": self.rule, "/stat/device": self.switch}[path]
            rows = [copy.deepcopy(rows)]
            return {"meta": {"rc": "ok"}, "data": rows} if return_raw else rows
        self.sent.append((method, path, copy.deepcopy(data)))
        if path == "/firewall-policies/batch":
            self.policy = copy.deepcopy(data[0])
        elif path.startswith("/firewall-policies/"):
            self.policy.update(data)
        elif path.startswith("/rest/portforward/"):
            self.rule = copy.deepcopy(data)
        elif path.startswith("/rest/device/"):
            self.switch.update(copy.deepcopy(data))
        return {"meta": {"rc": "ok"}, "data": [data]}


@pytest.fixture
def controller():
    return FakeController()


@pytest.fixture
def connection(controller):
    """ConnectionManager de verdade (o cache é o que está em teste), com a rede trocada."""
    c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p")
    c.request = controller.request
    return c


class TestWritesStartFromTheStoredObject:
    """Partir da cópia em cache desfazia o que outra pessoa mudou nos últimos 30 s."""

    @pytest.mark.asyncio
    async def test_firewall_update_keeps_a_change_made_after_the_list_was_cached(self, connection, controller):
        manager = FirewallManager(connection)
        await manager.get_firewall_policies(include_predefined=True)
        controller.policy["logging"] = True

        assert await manager.update_firewall_policy(POLICY_ID, {"name": "Novo"})
        assert controller.policy["logging"] is True
        assert controller.policy["name"] == "Novo"

    @pytest.mark.asyncio
    async def test_firewall_toggle_flips_the_current_state_not_the_cached_one(self, connection, controller):
        manager = FirewallManager(connection)
        await manager.get_firewall_policies(include_predefined=True)
        controller.policy["enabled"] = False

        assert await manager.toggle_firewall_policy(POLICY_ID)
        assert controller.policy["enabled"] is True

    @pytest.mark.asyncio
    async def test_port_forward_update_and_toggle(self, connection, controller):
        manager = FirewallManager(connection)
        await manager.get_port_forwards()
        controller.rule.update(src="203.0.113.7", enabled=False)

        assert await manager.update_port_forward(RULE_ID, {"name": "SSH2"})
        assert controller.rule["src"] == "203.0.113.7"
        await manager.get_port_forwards()
        controller.rule["enabled"] = True
        assert await manager.toggle_port_forward(RULE_ID)
        assert controller.rule["enabled"] is False

    @pytest.mark.asyncio
    async def test_switch_port_write_keeps_the_other_ports(self, connection, controller):
        manager = DeviceManager(connection)
        manager.WRITE_SETTLE_SECONDS = 0
        await manager.get_devices()
        controller.switch["port_overrides"][1]["poe_mode"] = "off"

        result = await manager.set_port_override("SW", 3, {"name": "Camera"})
        ports = {o["port_idx"]: o for o in controller.switch["port_overrides"]}
        assert ports[5]["poe_mode"] == "off"
        assert ports[3] == {"port_idx": 3, "poe_mode": "auto", "name": "Camera"}
        assert result["applied"] == {"name": "Camera"}

    @pytest.mark.asyncio
    async def test_simultaneous_switch_port_writes_do_not_undo_each_other(self, connection, controller):
        manager = DeviceManager(connection)
        manager.WRITE_SETTLE_SECONDS = 0
        await asyncio.gather(*(manager.set_port_override("SW", n, {"name": f"P{n}"}) for n in range(1, 9)))
        assert {o["port_idx"]: o.get("name") for o in controller.switch["port_overrides"]} == {n: f"P{n}" for n in range(1, 9)}

    @pytest.mark.asyncio
    async def test_radio_write_keeps_the_other_band(self, connection, controller):
        manager = DeviceManager(connection)
        manager.WRITE_SETTLE_SECONDS = 0
        controller.switch.update(type="uap", radio_table=[{"radio": "ng", "ht": 20, "channel": 1}, {"radio": "na", "ht": 80, "channel": 36}])
        await manager.get_devices()
        controller.switch["radio_table"][1]["channel"] = 149

        await manager.set_radio_config("SW", "2.4GHz", channel="auto")
        sent = {r["radio"]: r["channel"] for r in controller.sent[-1][2]["radio_table"]}
        assert sent == {"ng": "auto", "na": 149}

    @pytest.mark.asyncio
    async def test_static_route_traffic_route_and_vpn_updates(self, connection):
        from src.managers.traffic_route_manager import TrafficRouteManager
        from src.managers.vpn_manager import VpnManager

        rid = "5f00000000000000000000d1"
        stored = {"_id": rid, "name": "a", "note": "antes", "purpose": "remote-user-vpn", "vpn_type": "l2tp-server"}
        sent = []

        async def request(api_request, return_raw=False, site=None):
            if api_request.method == "get":
                return {"meta": {"rc": "ok"}, "data": [dict(stored)]} if return_raw else [dict(stored)]
            sent.append(dict(api_request.data))
            return {"meta": {"rc": "ok"}, "data": []}

        connection.request = request
        routing, traffic, vpn = RoutingManager(connection), TrafficRouteManager(connection), VpnManager(connection)
        for read, update in (
            (routing.get_routes, lambda: routing.update_route(rid, name="b")),
            (traffic.get_traffic_routes, lambda: traffic.update_traffic_route(rid, {"name": "b"})),
            (vpn.get_vpn_configs, lambda: vpn.update_vpn_config(rid, {"name": "b"})),
        ):
            stored["note"] = "antes"
            await read()
            stored["note"] = "depois"
            assert await update()
            assert (sent[-1]["name"], sent[-1]["note"]) == ("b", "depois")


class TestPolicyMerge:
    """`source`/`destination` eram trocados inteiros por uma mudança parcial."""

    STORED = {"zone_id": "z1", "matching_target": "IP", "ips": ["10.0.0.1"], "port_matching_type": "SPECIFIC", "port": "443"}

    def test_partial_endpoint_keeps_the_rest(self):
        merged = merge_policy_update({"source": self.STORED}, {"source": {"zone_id": "z2"}})
        assert merged["source"] == {**self.STORED, "zone_id": "z2"}

    def test_new_target_drops_the_old_selector_and_keeps_zone_and_port(self):
        merged = merge_policy_update({"source": self.STORED}, {"source": {"matching_target": "CLIENT", "client_macs": ["aa"]}})
        assert merged["source"] == {
            "zone_id": "z1", "matching_target": "CLIENT", "client_macs": ["aa"], "port_matching_type": "SPECIFIC", "port": "443",
        }

    def test_any_port_drops_the_old_port(self):
        merged = merge_policy_update({"source": self.STORED}, {"source": {"port_matching_type": "ANY"}})
        assert "port" not in merged["source"]
        assert merged["source"]["ips"] == ["10.0.0.1"]

    def test_stored_object_is_not_mutated(self):
        stored = {"source": dict(self.STORED)}
        merge_policy_update(stored, {"source": {"zone_id": "z2"}})
        assert stored == {"source": self.STORED}


class TestSecrets:
    @pytest.mark.parametrize("key", [
        "x_passphrase", "x_password", "x_wan_password", "sae_psk", "x_secret", "x_ipsec_pre_shared_key", "community",
        "wireguard_private_key", "x_openvpn_shared_secret_key", "private_preshared_keys", "apiKey", "x_authkey", "x_ca_key",
    ])
    def test_secret_names(self, key):
        assert is_secret_key(key)

    @pytest.mark.parametrize("key", ["name", "wpa_psk_radius", "public_key", "security", "key", "_id", "networkconf_id", "password_policy"])
    def test_ordinary_names(self, key):
        assert not is_secret_key(key)

    def test_nested_values_are_masked_and_state_stays_visible(self):
        wlan = {"name": "Loja", "x_passphrase": "segredo-1", "passphrase_autogenerated": True, "sae_psk": [], "x_iapp_key": "abc",
                "private_preshared_keys": [{"password": "segredo-2"}], "peers": [{"name": "p", "preshared_key": "segredo-3"}]}
        out = redact_secrets(wlan)
        assert "segredo" not in str(out)
        assert out["x_passphrase"] == REDACTED
        assert (out["name"], out["passphrase_autogenerated"], out["sae_psk"]) == ("Loja", True, [])
        assert wlan["x_passphrase"] == "segredo-1"

    def test_write_verification_compares_the_real_value_and_shows_the_mask(self):
        from src.utils.write_verification import verify_write

        r = verify_write({"x_passphrase": "nova"}, {"x_passphrase": "nova"}, {"x_passphrase": "velha"})
        assert r["applied"]["x_passphrase"] == {"value": REDACTED, "from": REDACTED}
        r = verify_write({"x_passphrase": "nova"}, {"x_passphrase": "velha"})
        assert r["ignored"] == [{"field": "x_passphrase", "requested": REDACTED, "stored": REDACTED}]

    def test_validation_error_does_not_quote_the_value(self, caplog):
        from src.validators import ResourceValidator

        schema = {"type": "object", "required": ["name"], "properties": {
            "x_passphrase": {"type": "string", "minLength": 8}, "security": {"enum": ["open", "wpapsk"]}}}
        v = ResourceValidator(schema, "WLAN")
        with caplog.at_level(logging.DEBUG):
            for params in ({"name": "a", "x_passphrase": "s3gr3d0"}, {"name": "a", "x_passphrase": 73313371}, {"name": "a", "security": "s3gr3d0"}):
                ok, message, _ = v.validate(params)
                assert not ok
                assert "s3gr3d0" not in message and "73313371" not in message
        assert "s3gr3d0" not in caplog.text and "73313371" not in caplog.text
        assert "'name' is a required property" in v.validate({})[1]
        assert "open" in v.validate({"name": "a", "security": "x"})[1]

    @pytest.mark.asyncio
    async def test_the_mask_is_never_written_back_as_the_secret(self):
        c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p")
        c.ensure_connected = AsyncMock(side_effect=AssertionError("não deveria chegar a conectar"))
        for data in ({"x_passphrase": REDACTED}, [{"peers": [{"preshared_key": REDACTED}]}]):
            with pytest.raises(ValueError, match="masked secret"):
                await c.request(ApiRequest(method="put", path="/rest/wlanconf/5f00000000000000000000a1", data=data))


class TestToolsMaskByDefault:
    @pytest.mark.asyncio
    async def test_wlan_details(self, monkeypatch):
        from src.tools import network

        monkeypatch.setattr(network, "parse_permission", lambda *a, **k: True)
        monkeypatch.setattr(network, "resolve_site_context", AsyncMock(return_value=("id", "Loja", "loja")))
        monkeypatch.setattr(network.network_manager, "get_wlan_details", AsyncMock(return_value={"name": "Loja", "x_passphrase": "segredo"}))
        assert (await network.get_wlan_details("w1"))["details"] == {"name": "Loja", "x_passphrase": REDACTED}
        assert (await network.get_wlan_details("w1", reveal_secrets=True))["details"]["x_passphrase"] == "segredo"

    @pytest.mark.asyncio
    async def test_vpn_details_and_list(self, monkeypatch):
        from src.tools import vpn

        config = {"_id": "v1", "x_ipsec_pre_shared_key": "segredo"}
        monkeypatch.setattr(vpn, "resolve_site_context", AsyncMock(return_value=("id", "Loja", "loja")))
        monkeypatch.setattr(vpn.vpn_manager, "get_vpn_config_details", AsyncMock(return_value=config))
        monkeypatch.setattr(vpn.vpn_manager, "get_vpn_configs", AsyncMock(return_value=[config]))
        assert "segredo" not in str(await vpn.get_vpn_config_details("v1"))
        assert "segredo" not in str(await vpn.list_vpn_configs())
        assert "segredo" in str(await vpn.get_vpn_config_details("v1", reveal_secrets=True))

    @pytest.mark.asyncio
    async def test_snmp(self, monkeypatch):
        from src.tools import system

        monkeypatch.setattr(system, "resolve_site_context", AsyncMock(return_value=("id", "Loja", "loja")))
        monkeypatch.setattr(system.system_manager, "get_settings", AsyncMock(return_value=[{"enabled": True, "community": "segredo"}]))
        assert (await system.get_snmp_settings())["snmp_settings"] == {"enabled": True, "community": REDACTED}
        assert (await system.get_snmp_settings(reveal_secrets=True))["snmp_settings"]["community"] == "segredo"


class TestLoginBackoff:
    """Repetir uma senha recusada bloqueia a conta do único controlador."""

    @pytest.fixture
    def conn(self, monkeypatch):
        c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p", max_retries=3, retry_delay=0)
        session = MagicMock(closed=False, close=AsyncMock())
        self.fake = MagicMock(login=AsyncMock(), request=AsyncMock(return_value={"data": []}))
        monkeypatch.setattr(cm, "Controller", MagicMock(return_value=self.fake))
        monkeypatch.setattr(cm.aiohttp, "ClientSession", MagicMock(return_value=session))
        monkeypatch.setattr(cm.aiohttp, "TCPConnector", MagicMock())
        monkeypatch.setattr(cm, "detect_with_retry", AsyncMock(return_value=False))
        monkeypatch.setattr(c, "_load_site_mappings", AsyncMock())
        self.now = 1000.0
        monkeypatch.setattr(cm.time, "monotonic", lambda: self.now)
        return c

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [Unauthorized("x"), LoginRequired("x"), cm.ResponseError("Call u received 429: b''")])
    async def test_a_rejected_login_is_tried_once_for_many_requests(self, conn, error):
        self.fake.login.side_effect = error
        for _ in range(5):
            with pytest.raises(ConnectionError, match="rejected the login"):
                await conn.request(ApiRequest(method="get", path="/stat/device"))
        assert self.fake.login.await_count == 1

    @pytest.mark.asyncio
    async def test_the_wait_doubles_and_success_clears_it(self, conn):
        self.fake.login.side_effect = Unauthorized("x")
        assert not await conn.initialize()
        assert conn._login_blocked_for() == cm.LOGIN_BACKOFF_BASE
        self.now += cm.LOGIN_BACKOFF_BASE
        assert not await conn.initialize()
        assert conn._login_blocked_for() == cm.LOGIN_BACKOFF_BASE * 2
        self.now += cm.LOGIN_BACKOFF_BASE * 2
        self.fake.login.side_effect = None
        assert await conn.initialize()
        assert (conn._login_blocked_for(), conn._login_rejections) == (0, 0)

    @pytest.mark.asyncio
    async def test_an_unreachable_controller_is_still_retried(self, conn):
        self.fake.login.side_effect = RequestError("fora do ar")
        assert not await conn.initialize()
        assert self.fake.login.await_count == 3
        assert conn._login_blocked_for() == 0


class TestBinaryDownload:
    @pytest.mark.asyncio
    async def test_an_expired_session_logs_in_again(self, monkeypatch):
        c = ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p")
        answers = [401, 200]

        def request(*_a, **_k):
            status = answers.pop(0)
            response = MagicMock(status=status, read=AsyncMock(return_value=b"backup"))
            return MagicMock(__aenter__=AsyncMock(return_value=response), __aexit__=AsyncMock(return_value=False))

        c._aiohttp_session = MagicMock(closed=False, request=request)
        monkeypatch.setattr(c, "ensure_connected", AsyncMock(return_value=True))
        monkeypatch.setattr(c, "initialize", AsyncMock(return_value=True))
        assert await c.request_bytes("/cmd/backup") == b"backup"
        c.initialize.assert_awaited_once()


class TestSmallerFixes:
    @pytest.mark.asyncio
    async def test_static_route_kind_goes_in_its_own_field(self):
        conn = MagicMock(site="default", request=AsyncMock(return_value={"meta": {"rc": "ok"}, "data": [{"_id": "r"}]}))
        await RoutingManager(conn).create_route("r", "10.0.0.0/24", "192.168.1.1")
        body = conn.request.await_args.args[0].data
        assert (body["type"], body["static-route_type"]) == ("static-route", "nexthop-route")

    @pytest.mark.parametrize("action,covered", [("delete", False), ("revoke", False), ("block", False), ("reboot", False), (None, True), ("update", True)])
    def test_auto_confirm_covers_only_reversible_changes(self, monkeypatch, action, covered):
        from src.utils.confirmation import should_auto_confirm

        monkeypatch.setenv("UNIFI_AUTO_CONFIRM", "true")
        assert should_auto_confirm(action) is covered

    @pytest.mark.asyncio
    async def test_block_and_delete_show_a_preview_even_with_auto_confirm(self):
        import inspect

        from src.tools import clients, hotspot, routing, traffic_routes, usergroups, vpn

        for fn in (clients.block_client, clients.unauthorize_guest, hotspot.revoke_voucher, routing.delete_static_route, traffic_routes.delete_traffic_route,
                   usergroups.delete_user_group, vpn.delete_vpn_config):
            assert "should_auto_confirm()" not in inspect.getsource(fn), fn.__name__

    @pytest.mark.parametrize("raw,expected", [("on", True), ("TRUE", True), ("1", True), ("off", False), ("no", False), (True, True), ("", False)])
    def test_boolean_settings(self, raw, expected):
        from src.bootstrap import parse_bool

        assert parse_bool(raw, "UNIFI_VERIFY_SSL") is expected

    def test_an_unknown_boolean_is_refused_instead_of_turning_tls_off(self):
        from src.bootstrap import parse_bool

        with pytest.raises(ValueError, match="UNIFI_VERIFY_SSL"):
            parse_bool("ture", "UNIFI_VERIFY_SSL")
