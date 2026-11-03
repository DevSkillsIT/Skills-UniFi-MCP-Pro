"""The HTTP transport must answer the clients it is bound for.

mcp 1.30 made `FastMCP()` install a loopback-only Host allowlist whenever it is
constructed with its default host (127.0.0.1). This server constructs it that
way and only later binds uvicorn to the configured host (0.0.0.0 in
production), so after the upgrade every client that reached the port by name
-- anything other than 127.0.0.1/localhost -- got `421 Misdirected Request`.
mcp 1.21.2 installed no Host policy at all.

The policy now follows the address actually bound: loopback keeps the
DNS-rebinding allowlist (a browser on the same machine is the threat it
addresses); a non-loopback bind is reached by remote clients by design and is
guarded by the bearer token, which a rebinding page cannot supply.
"""

from __future__ import annotations

import pytest
from mcp.server.fastmcp import FastMCP
from starlette.testclient import TestClient

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


def _status_for(bind_host: str, host_header: str) -> int:
    from src.utils.http_auth import transport_security_for

    # Constructed exactly as src/runtime.py does, then bound as src/main.py does.
    server = FastMCP(name="host-policy-test")
    server.settings.host = bind_host
    server.settings.transport_security = transport_security_for(bind_host)
    with TestClient(server.streamable_http_app(), base_url=f"http://{host_header}") as client:
        return client.post("/mcp", json=INITIALIZE, headers=HEADERS).status_code


def test_a_remote_client_reaches_a_server_bound_to_all_interfaces():
    assert _status_for("0.0.0.0", "mcp.example.test:8827") == 200


def test_a_loopback_bind_still_refuses_a_foreign_host():
    assert _status_for("127.0.0.1", "attacker.example.test:8827") == 421


def test_a_loopback_bind_still_serves_loopback():
    assert _status_for("127.0.0.1", "127.0.0.1:8827") == 200


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_loopback_binds_keep_the_rebinding_allowlist(host):
    from src.utils.http_auth import transport_security_for

    policy = transport_security_for(host)
    assert policy is not None and policy.enable_dns_rebinding_protection
    assert "127.0.0.1:*" in policy.allowed_hosts


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.10"])
def test_non_loopback_binds_carry_no_host_allowlist(host):
    from src.utils.http_auth import transport_security_for

    assert transport_security_for(host) is None


def test_main_applies_the_policy_for_the_bound_host():
    """main.py must set the policy where it sets the bind host, or the
    constructor's loopback default stays in force."""
    import ast
    from pathlib import Path

    source = (Path(__file__).resolve().parents[2] / "src" / "main.py").read_text()
    assigned = {
        ast.unparse(target)
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Assign)
        for target in node.targets
    }
    assert "server.settings.transport_security" in assigned
