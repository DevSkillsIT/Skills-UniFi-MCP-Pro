"""Object ids must never re-target a controller request path.

Managers build controller paths by interpolating an id into a fixed prefix
(`f"/rest/portforward/{rule_id}"`). aiounifi appends that path to the
controller origin, and yarl collapses dot segments -- including the
percent-encoded `%2e%2e` -- before the request is sent. The UniFi Network
application runs on Tomcat, which also strips `;` path parameters before
resolving dot segments, so `..;` acts as `..`. An id such as
`../firewallrule/<id>` therefore lands on `/rest/firewallrule/<id>`: another
resource family, past a permission gate that only authorised the first one.
(Upstream sirkirby/unifi-network-mcp AC-525.)

These tests pin two layers:

* every id that reaches a path is validated for its kind (24-hex ObjectId,
  settings section slug, known report name, site slug) before any request;
* `ConnectionManager` refuses a path whose path part could be re-targeted, as
  the backstop for a call site that forgets the first layer.

They also pin that a valid id still reaches the path it names.
"""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.exceptions import UnifiMCPError

# Synthetic ObjectIds: never use ids from a real controller in this public repo.
OID = "5f0c1e2d3a4b5c6d7e8f9a0b"
OTHER_OID = "0a9f8e7d6c5b4a3f2e1d0c9b"

TRAVERSAL_IDS = [
    f"../firewallrule/{OTHER_OID}",
    f"..%2ffirewallrule%2f{OTHER_OID}",
    f"%2e%2e/firewallrule/{OTHER_OID}",
    f"{OID}/../../firewallrule/{OTHER_OID}",
    f"..;/firewallrule/{OTHER_OID}",
    f"..\\firewallrule\\{OTHER_OID}",
    f"{OID}?_id={OTHER_OID}",
    f"{OID}#fragment",
    f"{OID}/",
    f"{OID}\n",
    "..",
    "",
]

MALFORMED_IDS = [
    OID[:-1],  # 23 hex
    OID + "0",  # 25 hex
    "zz0c1e2d3a4b5c6d7e8f9a0b",  # not hex
    "r1",
    None,
    12345,
]


def _identifier_error():
    """The error class the validators raise, imported lazily so a missing
    module fails the test that needs it instead of the whole collection."""
    from src.utils.request_paths import InvalidIdentifierError

    return InvalidIdentifierError


def _fake_connection(rows=None):
    """A ConnectionManager stand-in that records every request it is asked to make."""
    conn = MagicMock()
    conn.site = "default"
    conn.request = AsyncMock(return_value=rows if rows is not None else [])
    conn.request_unsited = AsyncMock(return_value=[])
    conn.resolve_slug = MagicMock(side_effect=lambda s: s or "default")
    conn.get_cached = MagicMock(return_value=None)
    conn._update_cache = MagicMock()
    conn._invalidate_cache = MagicMock()
    conn.ensure_connected = AsyncMock(return_value=True)
    conn.username = "api"
    return conn


def _paths_requested(conn):
    paths = [call.args[0].path for call in conn.request.call_args_list]
    paths += [call.args[0] for call in conn.request_unsited.call_args_list]
    return paths


def _assert_nothing_retargeted(conn):
    for path in _paths_requested(conn):
        assert "firewallrule" not in path, f"request re-targeted to {path!r}"
        assert ".." not in path and "%" not in path and ";" not in path, f"unsafe path sent: {path!r}"


# ---------------------------------------------------------------------------
# 1. Validators
# ---------------------------------------------------------------------------


class TestValidators:
    def test_object_id_accepts_a_controller_object_id(self):
        from src.utils.request_paths import object_id

        assert object_id(OID, "network") == OID
        assert object_id(OID.upper(), "network") == OID.upper()

    @pytest.mark.parametrize("value", TRAVERSAL_IDS + MALFORMED_IDS)
    def test_object_id_refuses_anything_else(self, value):
        from src.utils.request_paths import object_id

        with pytest.raises(_identifier_error()) as excinfo:
            object_id(value, "port forward")
        error = excinfo.value
        assert isinstance(error, UnifiMCPError)
        assert error.error_code == "INVALID_IDENTIFIER"
        assert "port forward" in error.message
        # The rejected value is arbitrary caller input that reaches logs and
        # MCP clients; it is never echoed back.
        if isinstance(value, str) and len(value) > 2:
            assert value not in error.message
            assert value not in str(error.to_dict())

    @pytest.mark.parametrize("value", ["snmp", "mgmt", "super_mgmt", "guest_access"])
    def test_settings_section_accepts_section_keys(self, value):
        from src.utils.request_paths import settings_section

        assert settings_section(value) == value

    @pytest.mark.parametrize("value", ["../mgmt", "snmp/../mgmt", "snmp%2f..", "snmp;x", "SNMP", "", None])
    def test_settings_section_refuses_paths(self, value):
        from src.utils.request_paths import settings_section

        with pytest.raises(_identifier_error()):
            settings_section(value)

    @pytest.mark.parametrize("value", ["hourly.site", "hourly.ap", "hourly.user", "daily.site", "5minutes.ap"])
    def test_report_name_accepts_known_reports(self, value):
        from src.utils.request_paths import report_name

        assert report_name(value) == value

    @pytest.mark.parametrize(
        "value", ["hourly.site/../../rest/firewallrule", "../rest/user", "hourly.dev", "hourly", "", None]
    )
    def test_report_name_refuses_unknown_reports(self, value):
        from src.utils.request_paths import report_name

        with pytest.raises(_identifier_error()):
            report_name(value)

    @pytest.mark.parametrize("value", ["default", "wx3k9a7q", "site_2", "a-b"])
    def test_site_slug_accepts_slugs(self, value):
        from src.utils.request_paths import site_slug

        assert site_slug(value) == value

    @pytest.mark.parametrize("value", ["../default", "default/../x", "de fault", "a%2fb", "a;b", "", None])
    def test_site_slug_refuses_paths(self, value):
        from src.utils.request_paths import site_slug

        with pytest.raises(_identifier_error()):
            site_slug(value)

    @pytest.mark.parametrize(
        "path",
        [
            f"/rest/networkconf/{OID}",
            "/stat/alarm?archived=true",
            f"/firewall-policies/{OID}",
            "/stat/report/hourly.site",
            "/api/self/sites",
        ],
    )
    def test_safe_paths_pass_the_backstop(self, path):
        from src.utils.request_paths import check_request_path

        check_request_path(path)

    @pytest.mark.parametrize(
        "path",
        [
            f"/rest/portforward/../firewallrule/{OID}",
            f"/rest/portforward/%2e%2e/firewallrule/{OID}",
            f"/rest/portforward/..;/firewallrule/{OID}",
            f"/rest/portforward/.;/{OID}",
            "/rest/portforward/./x",
            "/rest/port\\forward",
            "/rest/portforward#x",
            "/rest/port forward",
            "/rest/portforward/\x00",
            None,
        ],
    )
    def test_unsafe_paths_are_refused_by_the_backstop(self, path):
        from src.utils.request_paths import check_request_path

        with pytest.raises(_identifier_error()):
            check_request_path(path)


# ---------------------------------------------------------------------------
# 2. Backstop in ConnectionManager
# ---------------------------------------------------------------------------


class TestConnectionBackstop:
    @pytest.fixture
    def connection(self):
        from src.managers.connection_manager import ConnectionManager

        cm = ConnectionManager(host="controller.invalid", username="u", password="p")
        # Any attempt to reach the controller fails the test loudly.
        cm.ensure_connected = AsyncMock(side_effect=AssertionError("controller was contacted"))
        return cm

    @pytest.mark.asyncio
    async def test_request_refuses_a_retargeting_path(self, connection):
        from aiounifi.models.api import ApiRequest

        with pytest.raises(_identifier_error()):
            await connection.request(ApiRequest(method="delete", path=f"/rest/portforward/../firewallrule/{OID}"))

    @pytest.mark.asyncio
    async def test_request_refuses_a_retargeting_v2_path(self, connection):
        from aiounifi.models.api import ApiRequestV2

        with pytest.raises(_identifier_error()):
            await connection.request(ApiRequestV2(method="delete", path=f"/qos-rules/%2e%2e/trafficroutes/{OID}"))

    @pytest.mark.asyncio
    async def test_request_refuses_a_retargeting_site(self, connection):
        from aiounifi.models.api import ApiRequest

        # The slug is resolved after connecting (display names are loaded
        # there), so connecting is allowed; issuing the request is not.
        connection.ensure_connected = AsyncMock(return_value=True)
        connection.controller = MagicMock()
        connection._request_locked = AsyncMock(side_effect=AssertionError("request was issued"))
        with pytest.raises(_identifier_error()):
            await connection.request(ApiRequest(method="get", path="/stat/sta"), site="../../api/self")

    @pytest.mark.asyncio
    async def test_request_unsited_refuses_a_retargeting_path(self, connection):
        with pytest.raises(_identifier_error()):
            await connection.request_unsited(f"/api/stat/admin/../../cmd/sitemgr/{OID}", method="delete")

    @pytest.mark.asyncio
    async def test_request_bytes_refuses_a_retargeting_path_or_site(self, connection):
        with pytest.raises(_identifier_error()):
            await connection.request_bytes("/cmd/../../api/self/sites")

        connection.ensure_connected = AsyncMock(return_value=True)
        connection._aiohttp_session = MagicMock()
        connection._aiohttp_session.request = MagicMock(side_effect=AssertionError("request was issued"))
        with pytest.raises(_identifier_error()):
            await connection.request_bytes("/cmd/backup", site="..;")


# ---------------------------------------------------------------------------
# 3. Every manager method whose caller-supplied id becomes a path segment
# ---------------------------------------------------------------------------

# (module, class, method, positional args before the id, kwargs after it)
MANAGER_ID_METHODS = [
    ("network_manager", "NetworkManager", "get_network_details", {}),
    ("network_manager", "NetworkManager", "update_network", {"update_data": {"name": "x"}}),
    ("network_manager", "NetworkManager", "delete_network", {}),
    ("network_manager", "NetworkManager", "get_wlan_details", {}),
    ("network_manager", "NetworkManager", "update_wlan", {"update_data": {"name": "x"}}),
    ("network_manager", "NetworkManager", "delete_wlan", {}),
    ("firewall_manager", "FirewallManager", "toggle_firewall_policy", {}),
    ("firewall_manager", "FirewallManager", "delete_firewall_policy", {}),
    ("firewall_manager", "FirewallManager", "get_port_forward_by_id", {}),
    ("firewall_manager", "FirewallManager", "update_port_forward", {"updates": {"name": "x"}}),
    ("firewall_manager", "FirewallManager", "toggle_port_forward", {}),
    ("firewall_manager", "FirewallManager", "delete_port_forward", {}),
    ("routing_manager", "RoutingManager", "get_route_details", {}),
    ("routing_manager", "RoutingManager", "update_route", {"name": "x"}),
    ("routing_manager", "RoutingManager", "delete_route", {}),
    ("routing_manager", "RoutingManager", "enable_route", {}),
    ("vpn_manager", "VpnManager", "get_vpn_config_details", {}),
    ("vpn_manager", "VpnManager", "get_vpn_client_details", {}),
    ("vpn_manager", "VpnManager", "get_vpn_server_details", {}),
    ("vpn_manager", "VpnManager", "update_vpn_config", {"update_data": {"name": "x"}}),
    ("vpn_manager", "VpnManager", "delete_vpn_config", {}),
    ("vpn_manager", "VpnManager", "toggle_vpn_config", {}),
    ("usergroup_manager", "UsergroupManager", "get_usergroup_details", {}),
    ("usergroup_manager", "UsergroupManager", "update_usergroup", {"update_data": {"name": "x"}}),
    ("usergroup_manager", "UsergroupManager", "delete_usergroup", {}),
    ("qos_manager", "QosManager", "get_qos_rule_details", {}),
    ("qos_manager", "QosManager", "update_qos_rule", {"update_data": {"name": "x"}}),
    ("qos_manager", "QosManager", "delete_qos_rule", {}),
    ("traffic_route_manager", "TrafficRouteManager", "get_traffic_route_details", {}),
    ("traffic_route_manager", "TrafficRouteManager", "update_traffic_route", {"updates": {"enabled": True}}),
    ("traffic_route_manager", "TrafficRouteManager", "toggle_traffic_route", {}),
    ("traffic_route_manager", "TrafficRouteManager", "delete_traffic_route", {}),
]


def _manager(module, cls, conn):
    mod = importlib.import_module(f"src.managers.{module}")
    return getattr(mod, cls)(conn)


@pytest.mark.asyncio
@pytest.mark.parametrize("module,cls,method,kwargs", MANAGER_ID_METHODS, ids=lambda v: v if isinstance(v, str) else "")
@pytest.mark.parametrize("bad_id", TRAVERSAL_IDS[:6] + ["r1"], ids=range(7))
async def test_manager_refuses_a_retargeting_id(module, cls, method, kwargs, bad_id):
    conn = _fake_connection()
    manager = _manager(module, cls, conn)

    with pytest.raises(_identifier_error()) as excinfo:
        await getattr(manager, method)(bad_id, **kwargs)

    assert excinfo.value.error_code == "INVALID_IDENTIFIER"
    assert conn.request.call_count == 0, f"{method} contacted the controller with an invalid id"


# Write methods that issue the path straight away for a valid id, and the path
# they must address.
DIRECT_WRITES = [
    ("network_manager", "NetworkManager", "delete_network", "delete", f"/rest/networkconf/{OID}"),
    ("network_manager", "NetworkManager", "delete_wlan", "delete", f"/rest/wlanconf/{OID}"),
    ("firewall_manager", "FirewallManager", "delete_firewall_policy", "delete", f"/firewall-policies/{OID}"),
    ("firewall_manager", "FirewallManager", "delete_port_forward", "delete", f"/rest/portforward/{OID}"),
    ("routing_manager", "RoutingManager", "delete_route", "delete", f"/rest/routing/{OID}"),
    ("usergroup_manager", "UsergroupManager", "delete_usergroup", "delete", f"/rest/usergroup/{OID}"),
    ("qos_manager", "QosManager", "delete_qos_rule", "delete", f"/qos-rules/{OID}"),
    ("traffic_route_manager", "TrafficRouteManager", "delete_traffic_route", "delete", f"/trafficroutes/{OID}"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("module,cls,method,verb,path", DIRECT_WRITES, ids=lambda v: v if isinstance(v, str) else "")
async def test_valid_id_still_reaches_its_path(module, cls, method, verb, path):
    conn = _fake_connection(rows={"meta": {"rc": "ok"}, "data": []})
    manager = _manager(module, cls, conn)

    await getattr(manager, method)(OID)

    sent = [(c.args[0].method, c.args[0].path) for c in conn.request.call_args_list]
    assert (verb, path) in sent


@pytest.mark.asyncio
async def test_valid_id_still_updates_through_the_lookup():
    """An update with a valid id finds the object and writes to its own path."""
    from src.managers.network_manager import NetworkManager

    stored = {"_id": OID, "name": "LAN", "purpose": "corporate"}

    async def _request(api_request, return_raw=False, site=None):
        if api_request.method == "get":
            return [stored]
        envelope = {"meta": {"rc": "ok"}, "data": [stored]}
        return envelope if return_raw else envelope["data"]

    conn = _fake_connection()
    conn.request = AsyncMock(side_effect=_request)
    manager = NetworkManager(conn)

    assert await manager.update_network(OID, {"name": "LAN 2"}) is True
    writes = [c.args[0] for c in conn.request.call_args_list if c.args[0].method == "put"]
    assert [w.path for w in writes] == [f"/rest/networkconf/{OID}"]


@pytest.mark.asyncio
@pytest.mark.parametrize("section", ["../mgmt", "snmp/../../rest/firewallrule"])
async def test_settings_section_is_validated(section):
    from src.managers.system_manager import SystemManager

    conn = _fake_connection()
    manager = SystemManager(conn)

    with pytest.raises(_identifier_error()):
        await manager.get_settings(section)
    with pytest.raises(_identifier_error()):
        await manager.update_settings(section, {"enabled": True})
    assert conn.request.call_count == 0


@pytest.mark.asyncio
async def test_report_name_is_validated():
    from src.managers.stats_manager import StatsManager

    conn = _fake_connection()
    manager = StatsManager(conn, MagicMock())

    with pytest.raises(_identifier_error()):
        await manager._report("hourly.site/../../../rest/firewallrule", ["num_sta"], 1, None)
    assert conn.request.call_count == 0


# ---------------------------------------------------------------------------
# 4. Ids that come back from the controller are validated too
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_device_id_from_the_controller_is_validated():
    from src.managers.device_manager import DeviceManager

    conn = _fake_connection(rows={"meta": {"rc": "ok"}, "data": []})
    manager = DeviceManager(conn)
    device = SimpleNamespace(raw={"_id": f"../firewallrule/{OTHER_OID}", "mac": "aa:bb:cc:dd:ee:ff"})
    manager.get_device_details = AsyncMock(return_value=device)

    with pytest.raises(_identifier_error()):
        await manager.rename_device("aa:bb:cc:dd:ee:ff", "ap")
    _assert_nothing_retargeted(conn)
    assert not [c for c in conn.request.call_args_list if c.args[0].method == "put"]


@pytest.mark.asyncio
async def test_client_id_from_the_controller_is_validated():
    from src.managers.client_manager import ClientManager

    conn = _fake_connection(rows={"meta": {"rc": "ok"}, "data": []})
    manager = ClientManager(conn)
    client = SimpleNamespace(raw={"_id": f"..;/firewallrule/{OTHER_OID}", "mac": "aa:bb:cc:dd:ee:ff", "noted": False})
    manager.get_client_details = AsyncMock(return_value=client)

    with pytest.raises(_identifier_error()):
        await manager.rename_client("aa:bb:cc:dd:ee:ff", "laptop")
    with pytest.raises(_identifier_error()):
        await manager.set_client_ip_settings("aa:bb:cc:dd:ee:ff", use_fixedip=True, fixed_ip="10.0.0.5")
    assert not [c for c in conn.request.call_args_list if c.args[0].method == "put"]


@pytest.mark.asyncio
async def test_admin_id_from_the_controller_is_validated():
    from src.managers.system_manager import SystemManager

    conn = _fake_connection()
    manager = SystemManager(conn)
    manager.get_admin_user_details = AsyncMock(
        return_value={"_id": f"../../cmd/sitemgr/{OTHER_OID}", "name": "someone-else"}
    )

    with pytest.raises(_identifier_error()):
        await manager.delete_admin_user("someone-else")
    assert conn.request_unsited.call_count == 0


# ---------------------------------------------------------------------------
# 5. Every tool whose id reaches one of those paths answers with a clear error
# ---------------------------------------------------------------------------

# (tool module, tool function, id kwarg, manager attr, manager module, manager class, extra kwargs)
TOOL_CASES = [
    ("network", "get_network_details", "network_id", "network_manager", "network_manager", "NetworkManager", {}),
    ("network", "update_network", "network_id", "network_manager", "network_manager", "NetworkManager",
     {"update_data": {"name": "x"}, "confirm": True}),
    ("network", "get_wlan_details", "wlan_id", "network_manager", "network_manager", "NetworkManager", {}),
    ("network", "update_wlan", "wlan_id", "network_manager", "network_manager", "NetworkManager",
     {"update_data": {"name": "x"}, "confirm": True}),
    ("firewall", "toggle_firewall_policy", "policy_id", "firewall_manager", "firewall_manager", "FirewallManager",
     {"confirm": True}),
    ("port_forwards", "get_port_forward", "port_forward_id", "firewall_manager", "firewall_manager",
     "FirewallManager", {}),
    ("port_forwards", "toggle_port_forward", "port_forward_id", "firewall_manager", "firewall_manager",
     "FirewallManager", {"confirm": True}),
    ("port_forwards", "update_port_forward", "port_forward_id", "firewall_manager", "firewall_manager",
     "FirewallManager", {"update_data": {"name": "x"}, "confirm": True}),
    ("qos", "get_qos_rule_details", "rule_id", "qos_manager", "qos_manager", "QosManager", {}),
    ("qos", "toggle_qos_rule_enabled", "rule_id", "qos_manager", "qos_manager", "QosManager", {"confirm": True}),
    ("qos", "update_qos_rule", "rule_id", "qos_manager", "qos_manager", "QosManager",
     {"update_data": {"name": "x"}, "confirm": True}),
    ("routing", "get_static_route_details", "route_id", "routing_manager", "routing_manager", "RoutingManager", {}),
    ("routing", "update_static_route", "route_id", "routing_manager", "routing_manager", "RoutingManager",
     {"update_data": {"name": "x"}, "confirm": True}),
    ("routing", "delete_static_route", "route_id", "routing_manager", "routing_manager", "RoutingManager",
     {"confirm": True}),
    ("traffic_routes", "get_traffic_route_details", "route_id", "traffic_route_manager", "traffic_route_manager",
     "TrafficRouteManager", {}),
    ("traffic_routes", "update_traffic_route", "route_id", "traffic_route_manager", "traffic_route_manager",
     "TrafficRouteManager", {"update_data": {"enabled": True}, "confirm": True}),
    ("traffic_routes", "delete_traffic_route", "route_id", "traffic_route_manager", "traffic_route_manager",
     "TrafficRouteManager", {"confirm": True}),
    ("usergroups", "get_user_group_details", "group_id", "usergroup_manager", "usergroup_manager",
     "UsergroupManager", {}),
    ("usergroups", "update_user_group", "group_id", "usergroup_manager", "usergroup_manager", "UsergroupManager",
     {"update_data": {"name": "x"}, "confirm": True}),
    ("usergroups", "delete_user_group", "group_id", "usergroup_manager", "usergroup_manager", "UsergroupManager",
     {"confirm": True}),
    ("vpn", "get_vpn_config_details", "config_id", "vpn_manager", "vpn_manager", "VpnManager", {}),
    ("vpn", "update_vpn_config", "config_id", "vpn_manager", "vpn_manager", "VpnManager",
     {"update_data": {"name": "x"}, "confirm": True}),
    ("vpn", "delete_vpn_config", "config_id", "vpn_manager", "vpn_manager", "VpnManager", {"confirm": True}),
]


def _wire_tool(monkeypatch, tool_module, manager_attr, manager_module, manager_class):
    mod = importlib.import_module(f"src.tools.{tool_module}")
    conn = _fake_connection()
    monkeypatch.setattr(mod, manager_attr, _manager(manager_module, manager_class, conn))
    monkeypatch.setattr(mod, "resolve_site_context", AsyncMock(return_value=("sid", "Site", "default")))
    monkeypatch.setattr(mod, "parse_permission", lambda *args, **kwargs: True)
    return mod, conn


def _error_text(result):
    return " ".join(str(result.get(k, "")) for k in ("error", "message")).lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", TOOL_CASES, ids=lambda c: c[1])
async def test_tool_rejects_a_retargeting_id_with_a_clear_error(monkeypatch, case):
    tool_module, tool_name, id_kwarg, manager_attr, manager_module, manager_class, extra = case
    mod, conn = _wire_tool(monkeypatch, tool_module, manager_attr, manager_module, manager_class)
    bad_id = f"../firewallrule/{OTHER_OID}"

    result = await getattr(mod, tool_name)(**{id_kwarg: bad_id}, **extra)

    assert result.get("success") is False
    text = _error_text(result)
    assert "invalid" in text and "identifier" in text, f"{tool_name} answered: {result}"
    assert bad_id not in str(result)
    _assert_nothing_retargeted(conn)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", TOOL_CASES, ids=lambda c: c[1])
async def test_tool_accepts_a_valid_id(monkeypatch, case):
    """A well-formed id is not refused as malformed; it reaches the lookup."""
    tool_module, tool_name, id_kwarg, manager_attr, manager_module, manager_class, extra = case
    mod, conn = _wire_tool(monkeypatch, tool_module, manager_attr, manager_module, manager_class)

    result = await getattr(mod, tool_name)(**{id_kwarg: OID}, **extra)

    assert "identifier" not in _error_text(result), f"{tool_name} refused a valid id: {result}"
    assert conn.request.call_count >= 1, f"{tool_name} never looked the id up"


# ---------------------------------------------------------------------------
# 6. No path interpolation in a manager escapes a validator
# ---------------------------------------------------------------------------

_VALIDATORS = {"object_id", "site_slug", "settings_section", "report_name"}


def _path_interpolations():
    """Every `{...}` inside an f-string path literal (`f"/..."`) in src/managers."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "src" / "managers"
    found = []
    for source in sorted(root.glob("*.py")):
        tree = ast.parse(source.read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.JoinedStr) or not node.values:
                continue
            head = node.values[0]
            if not (isinstance(head, ast.Constant) and isinstance(head.value, str) and head.value.startswith("/")):
                continue
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    found.append((f"{source.name}:{node.lineno}", part.value))
    return found


def test_the_scan_finds_the_path_interpolations():
    # 28 interpolations at the time of writing; a scan that finds none would
    # make the next test pass vacuously.
    assert len(_path_interpolations()) >= 28


@pytest.mark.parametrize("where,expr", _path_interpolations(), ids=lambda v: v if isinstance(v, str) else "")
def test_every_path_interpolation_is_validated(where, expr):
    import ast

    assert (
        isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in _VALIDATORS
    ), f"{where}: `{ast.unparse(expr)}` reaches a controller path without a request_paths validator"
