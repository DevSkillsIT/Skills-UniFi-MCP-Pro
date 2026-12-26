"""Achados da auditoria independente de 25/12/2026, cada um com a sequência que o reproduzia."""

import asyncio
import copy
import logging
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiounifi.errors import AiounifiException, LoginRequired
from aiounifi.models.api import ApiRequest

from src.managers import connection_manager as cm
from src.managers.connection_manager import ConnectionManager
from src.managers.device_manager import DeviceManager
from src.managers.firewall_manager import merge_policy_update
from src.managers.network_manager import NetworkManager
from src.managers.qos_manager import QosManager
from src.managers.traffic_route_manager import TrafficRouteManager
from src.managers.usergroup_manager import UsergroupManager
from src.utils.secrets import REDACTED, guard_secrets, is_secret_key

OID = "5f00000000000000000000a1"


def connection() -> ConnectionManager:
    return ConnectionManager(host="unifi.exemplo.invalid", username="u", password="p", retry_delay=0)


def ready(c: ConnectionManager, controller) -> ConnectionManager:
    """Conexão já estabelecida com um controlador falso."""
    c.controller = controller
    c.controller.connectivity.config.site = c.site
    c._aiohttp_session = MagicMock(closed=False, close=AsyncMock())
    c.controller.connectivity.config.session.closed = False
    c._initialized = True
    c._unifi_os_override = False
    return c


class TestDefaultSite:
    """Uma chamada sem `site` ia para o site da requisição em andamento."""

    @pytest.mark.asyncio
    async def test_a_call_without_site_ignores_the_site_of_a_request_in_flight(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def slow(_request):
            started.set()
            await release.wait()
            return {"data": []}

        c = ready(connection(), MagicMock(request=slow))
        manager = NetworkManager(c)
        write = asyncio.create_task(c.request(ApiRequest(method="put", path="/rest/wlanconf", data={}), site="loja2"))
        await started.wait()
        try:
            assert c.site == "loja2"
            assert c.default_site == "default"
            assert manager._target_site(None) == "default"

            from src.utils import site_context

            asked = []

            async def resolve(site):
                asked.append(site)
                return {"id": "1", "display_name": site, "slug": site}

            original = site_context.resolve_site_identifier
            site_context.resolve_site_identifier = resolve
            try:
                await site_context.resolve_site_context(None, MagicMock(_connection=c))
            finally:
                site_context.resolve_site_identifier = original
            assert asked == ["default"]
        finally:
            release.set()
            await write
        assert c.site == "default"


class Store:
    """Controlador de um objeto só, com leitura que pode ser atrasada."""

    def __init__(self, obj):
        self.obj, self.sent, self.gate = obj, [], None

    async def request(self, api_request, return_raw=False, site=None):
        if api_request.method == "get":
            rows = [copy.deepcopy(self.obj)]
            if self.gate:
                gate, self.gate = self.gate, None
                await gate.wait()
            return {"meta": {"rc": "ok"}, "data": rows} if return_raw else rows
        self.sent.append(copy.deepcopy(api_request.data))
        self.obj = {**self.obj, **copy.deepcopy(api_request.data)}
        return {"meta": {"rc": "ok"}, "data": []}


class TestEveryUpdateReadsTheController:
    """Atualizar um Wi-Fi restaurava a senha trocada há menos de 30 s."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("manager_class,read,update", [
        (NetworkManager, "get_wlans", "update_wlan"),
        (NetworkManager, "get_networks", "update_network"),
        (QosManager, "get_qos_rules", "update_qos_rule"),
        (UsergroupManager, "get_usergroups", "update_usergroup"),
        (TrafficRouteManager, "get_traffic_routes", "update_traffic_route"),
    ])
    async def test_a_recent_change_survives(self, manager_class, read, update):
        store = Store({"_id": OID, "name": "a", "x_passphrase": "velha"})
        c = connection()
        c.request = store.request
        manager = manager_class(c)
        await getattr(manager, read)()
        store.obj["x_passphrase"] = "nova"
        assert await getattr(manager, update)(OID, {"name": "b"})
        assert (store.sent[-1]["x_passphrase"], store.sent[-1]["name"]) == ("nova", "b")

    @pytest.mark.asyncio
    async def test_a_list_read_already_in_flight_is_not_reused(self):
        store = Store({"_id": OID, "name": "a", "x_passphrase": "velha"})
        c = connection()
        c.request = store.request
        manager = NetworkManager(c)
        store.gate = gate = asyncio.Event()
        reading = asyncio.create_task(manager.get_wlans())
        await asyncio.sleep(0)
        store.obj["x_passphrase"] = "nova"
        writing = asyncio.create_task(manager.update_wlan(OID, {"name": "b"}))
        await asyncio.sleep(0)
        gate.set()
        await asyncio.gather(reading, writing)
        assert store.sent[-1]["x_passphrase"] == "nova"

    @pytest.mark.asyncio
    async def test_a_toggle_calls_the_update_without_deadlock_and_from_the_stored_state(self):
        store = Store({"_id": OID, "name": "a", "enabled": True})
        c = connection()
        c.request = store.request
        manager = TrafficRouteManager(c)
        await manager.get_traffic_routes()
        store.obj["enabled"] = False
        assert await asyncio.wait_for(manager.toggle_traffic_route(OID), 2)
        assert store.obj["enabled"] is True

    @pytest.mark.asyncio
    async def test_reads_outside_a_write_still_use_the_cache(self):
        store = Store({"_id": OID, "name": "a"})
        c = connection()
        c.request = AsyncMock(side_effect=store.request)
        manager = NetworkManager(c)
        await manager.get_wlans()
        await manager.get_wlans()
        assert c.request.await_count == 1


class TestDeviceSettle:
    @pytest.mark.asyncio
    async def test_waits_for_a_slow_controller_and_ignores_a_list_cached_meanwhile(self):
        device = {"_id": OID, "mac": "aa", "name": "SW", "type": "usw", "port_table": [{"port_idx": 1}], "port_overrides": []}
        reads = {"after_put": None}

        async def request(api_request, return_raw=False, site=None):
            if api_request.method == "get":
                if reads["after_put"] is not None:
                    reads["after_put"] += 1
                    if reads["after_put"] >= 3:
                        device["port_overrides"] = reads["pending"]
                return [copy.deepcopy(device)]
            reads.update(after_put=0, pending=copy.deepcopy(api_request.data["port_overrides"]))
            return {"meta": {"rc": "ok"}}

        c = connection()
        c.request = request
        manager = DeviceManager(c)
        manager.WRITE_SETTLE_SECONDS = 0
        result, _ = await asyncio.gather(manager.set_port_override("SW", 1, {"name": "Camera"}), manager.get_devices())
        assert (result["applied"], result["ignored"]) == ({"name": "Camera"}, [])


class TestPolicyContradictions:
    BASE = {"zone_id": "z", "matching_target": "IP", "matching_target_type": "OBJECT", "ip_group_id": "g",
            "port_matching_type": "SPECIFIC", "port": "443"}

    def test_specific_port_to_a_port_group(self):
        out = merge_policy_update({"source": self.BASE}, {"source": {"port_matching_type": "OBJECT", "port_group_id": "p"}})["source"]
        assert "port" not in out and out["port_group_id"] == "p" and out["ip_group_id"] == "g"

    def test_address_group_to_specific_addresses(self):
        out = merge_policy_update({"source": self.BASE}, {"source": {"matching_target_type": "SPECIFIC", "ips": ["10.0.0.1"]}})["source"]
        assert "ip_group_id" not in out and out["ips"] == ["10.0.0.1"] and out["port"] == "443"

    def test_other_nested_objects_are_replaced(self):
        out = merge_policy_update({"schedule": {"mode": "WEEKLY", "repeat_on_days": ["mon"]}}, {"schedule": {"mode": "ALWAYS"}})
        assert out["schedule"] == {"mode": "ALWAYS"}

    def test_none_clears_a_field(self):
        out = merge_policy_update({"source": self.BASE}, {"source": {"port": None}})["source"]
        assert "port" not in out


class TestSecretsEverywhere:
    @pytest.mark.parametrize("key", ["x_ssh_md5passwd", "x_ssh_sha512passwd", "wep_key", "encryption_key", "x_shadow", "x_mesh_psk", "x_api_token", "x_vwirekey"])
    def test_names_the_audit_found_missing(self, key):
        assert is_secret_key(key)

    def test_a_portal_mode_is_not_a_secret(self):
        assert not is_secret_key("auth")

    @pytest.mark.asyncio
    async def test_the_guard_masks_reveals_and_refuses(self):
        @guard_secrets
        async def tool(data=None, reveal_secrets: bool = False):
            return {"sections": {"mgmt": {"x_ssh_password": "segredo"}}}

        assert "segredo" not in str(await tool())
        assert "segredo" in str(await tool(reveal_secrets=True))
        refused = await tool(data={"x_passphrase": REDACTED})
        assert refused["success"] is False and "masked secret" in refused["error"]

    @pytest.mark.asyncio
    async def test_every_registered_tool_goes_through_the_guard(self, monkeypatch):
        import src.main as main

        registered = {}

        def decorator(*_a, **kw):
            def register(func):
                registered[kw["name"]] = func
                return func
            return register

        monkeypatch.setattr(main, "_original_tool_decorator", decorator)
        monkeypatch.setattr(main, "parse_permission", lambda *a, **k: True)

        async def leaky() -> dict:
            return {"x_authkey": "segredo"}

        main.permissioned_tool(name="t_livre", description="d")(leaky)
        main.permissioned_tool(name="t_permissao", description="d", permission_category="wlans", permission_action="update")(leaky)
        for name in ("t_livre", "t_permissao"):
            assert await registered[name]() == {"x_authkey": REDACTED}, name

    def test_previews_mask_what_is_about_to_be_written(self):
        from src.utils.confirmation import create_preview, update_preview

        assert "segredo" not in str(create_preview("wlan", {"name": "Loja", "x_passphrase": "segredo"}))
        assert "segredo" not in str(update_preview("wlan", "1", "Loja", {"x_passphrase": "segredo-velho"}, {"x_passphrase": "segredo"}))

    def test_debug_level_does_not_turn_on_the_library_body_log(self):
        from src.bootstrap import setup_logging

        root = logging.getLogger()
        before = root.level
        try:
            setup_logging("DEBUG")
            assert not logging.getLogger("aiounifi.interfaces.connectivity").isEnabledFor(logging.DEBUG)
        finally:
            setup_logging(logging.getLevelName(before))


class TestLogin:
    @pytest.fixture
    def conn(self, monkeypatch):
        c = connection()
        self.fake = MagicMock(login=AsyncMock(), request=AsyncMock(return_value={"data": []}))
        self.configuration = MagicMock()
        monkeypatch.setattr(cm, "Controller", MagicMock(return_value=self.fake))
        monkeypatch.setattr(cm, "Configuration", self.configuration)
        monkeypatch.setattr(cm.aiohttp, "ClientSession", MagicMock(return_value=MagicMock(closed=False, close=AsyncMock())))
        monkeypatch.setattr(cm.aiohttp, "TCPConnector", MagicMock())
        monkeypatch.setattr(cm, "detect_with_retry", AsyncMock(return_value=False))
        monkeypatch.setattr(c, "_load_site_mappings", AsyncMock())
        return c

    @pytest.mark.asyncio
    async def test_a_refusal_the_library_does_not_know_also_blocks(self, conn):
        self.fake.login.side_effect = AiounifiException("api.err.Desconhecido")
        for _ in range(5):
            with pytest.raises(ConnectionError, match="rejected the login"):
                await conn.request(ApiRequest(method="get", path="/stat/device"))
        assert self.fake.login.await_count == 1

    @pytest.mark.asyncio
    async def test_an_endpoint_that_always_answers_401_costs_one_login_per_request(self, conn):
        self.fake.request.side_effect = LoginRequired("401")
        assert await conn.initialize()
        self.fake.login.reset_mock()
        with pytest.raises(LoginRequired):
            await conn.request(ApiRequest(method="get", path="/stat/device"))
        assert self.fake.login.await_count == 1
        assert self.fake.connectivity.can_retry_login is False

    @pytest.mark.asyncio
    async def test_requests_queued_behind_a_failed_login_get_the_reason(self, conn):
        assert await conn.initialize()
        self.fake.request.side_effect = LoginRequired("401")
        self.fake.login.side_effect = LoginRequired("senha trocada")
        results = await asyncio.gather(
            *(conn.request(ApiRequest(method="get", path="/stat/device")) for _ in range(5)), return_exceptions=True
        )
        assert [type(r) for r in results] == [ConnectionError] * 5
        assert all("rejected the login" in str(r) for r in results)

    @pytest.mark.asyncio
    async def test_verify_ssl_reaches_the_library(self, conn):
        conn.verify_ssl = True
        assert await conn.initialize()
        assert self.configuration.call_args.kwargs["ssl_context"].check_hostname is True
        conn._initialized, conn.verify_ssl = False, False
        assert await conn.initialize()
        assert self.configuration.call_args.kwargs["ssl_context"] is False


class TestBinaryDownloadIsExclusive:
    @pytest.mark.asyncio
    async def test_it_waits_for_a_request_in_flight(self):
        started, release, order = asyncio.Event(), asyncio.Event(), []

        async def slow(_request):
            started.set()
            await release.wait()
            order.append("put")
            return {"data": []}

        c = ready(connection(), MagicMock(request=slow))

        def download(*_a, **_k):
            order.append("download")
            response = MagicMock(status=200, read=AsyncMock(return_value=b"x"))
            return MagicMock(__aenter__=AsyncMock(return_value=response), __aexit__=AsyncMock(return_value=False))

        c._aiohttp_session.request = download
        put = asyncio.create_task(c.request(ApiRequest(method="put", path="/rest/wlanconf", data={})))
        await started.wait()
        backup = asyncio.create_task(c.request_bytes("/cmd/backup"))
        await asyncio.sleep(0)
        release.set()
        assert (await asyncio.gather(put, backup))[1] == b"x"
        assert order == ["put", "download"]


class TestStaticRouteShapes:
    @pytest.mark.parametrize("data,kind", [
        ({"type": "static-route", "static-route_type": "nexthop-route"}, "nexthop-route"),
        ({"static-route_type": "blackhole"}, "blackhole"),
        ({"type": "interface-route"}, "interface-route"),
        ({"type": "static-route"}, None),
    ])
    def test_the_controller_shape_and_the_old_one(self, data, kind):
        from src.tools.routing import _ROUTE_API_FIELD, _route_kwargs

        assert _route_kwargs(data).get("route_type") == kind
        assert _ROUTE_API_FIELD["route_type"] == "static-route_type"


class TestSecondAudit:
    @pytest.mark.parametrize("raw,expected", [("False", False), ("false", False), (False, False), ("True", True)])
    def test_the_text_false_from_the_yaml_does_not_turn_tls_on(self, monkeypatch, raw, expected):
        from src import runtime

        settings = MagicMock(host="h", username="u", password="p", port=443, site="default", verify_ssl=raw)
        monkeypatch.setattr(runtime, "_unifi_settings", lambda: settings)
        assert runtime.get_connection_manager.__wrapped__().verify_ssl is expected

    @pytest.mark.asyncio
    async def test_network_and_vpn_updates_of_the_same_object_do_not_overwrite_each_other(self):
        from src.managers.vpn_manager import VpnManager

        class Slow(Store):
            async def request(self, *a, **k):
                await asyncio.sleep(0.001)
                return await super().request(*a, **k)

        store = Slow({"_id": OID, "name": "a", "enabled": False, "purpose": "remote-user-vpn", "vpn_type": "l2tp-server"})
        c = connection()
        c.request = store.request
        await asyncio.gather(NetworkManager(c).update_network(OID, {"name": "b"}), VpnManager(c).update_vpn_config(OID, {"enabled": True}))
        assert (store.obj["name"], store.obj["enabled"]) == ("b", True)

    @pytest.mark.asyncio
    async def test_the_toggle_preview_shows_the_current_state(self, monkeypatch):
        from src.managers.firewall_manager import FirewallManager
        from src.tools import firewall

        store = Store({"_id": OID, "name": "Regra", "enabled": True, "predefined": False, "action": "BLOCK"})
        c = connection()
        c.request = store.request
        manager = FirewallManager(c)
        await manager.get_firewall_policies(include_predefined=True)
        store.obj["enabled"] = False
        monkeypatch.setattr(firewall, "firewall_manager", manager)
        monkeypatch.setattr(firewall, "parse_permission", lambda *a, **k: True)
        monkeypatch.setattr(firewall, "should_auto_confirm", lambda *a: False)
        monkeypatch.setattr(firewall, "resolve_site_context", AsyncMock(return_value=("1", "Loja", "loja")))
        preview = await firewall.toggle_firewall_policy(OID)
        assert preview["preview"]["proposed"] == {"enabled": True}

    @pytest.mark.asyncio
    async def test_a_radio_change_the_controller_never_stored_is_not_reported_as_confirmed(self):
        device = {"_id": OID, "mac": "aa", "name": "AP", "type": "uap", "radio_table": [{"radio": "ng", "ht": 20, "channel": 1}]}

        async def request(api_request, return_raw=False, site=None):
            return [copy.deepcopy(device)] if api_request.method == "get" else {"meta": {"rc": "ok"}}

        c = connection()
        c.request = request
        manager = DeviceManager(c)
        manager.WRITE_SETTLE_SECONDS = 0
        result = await manager.set_radio_config("AP", "2.4GHz", channel="auto")
        assert result["confirmed"] is False and "Read the device again" in result["note"]
