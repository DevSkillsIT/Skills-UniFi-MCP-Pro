"""Validation for every value that becomes part of a controller request path.

Managers build controller paths by interpolating an id into a fixed prefix,
``f"/rest/portforward/{rule_id}"``. aiounifi appends that path to the controller
origin and yarl collapses dot segments -- including percent-encoded ``%2e%2e``
-- before the request is sent. The Network application runs on Tomcat, which
strips ``;`` path parameters before resolving dot segments, so ``..;`` acts as
``..`` as well. An id such as ``../firewallrule/<id>`` therefore lands on
``/rest/firewallrule/<id>``: a different resource family, past a permission
gate that only authorised the first one. (Upstream sirkirby/unifi-network-mcp
AC-525, #923.)

Two layers close that:

* A strict validator per kind of value, applied where the value enters a
  manager and again where it is interpolated. Each kind accepts exactly the
  shape the controller produces -- a 24-hex ObjectId, a settings section key,
  a report this server knows, a site slug -- so no path separator, dot segment,
  percent sign or parameter delimiter can get through.
* :func:`check_request_path` in ``ConnectionManager``, refusing any path whose
  path part could be re-targeted, for a call site that forgets the first layer.

Neither layer echoes the rejected value: it is arbitrary caller input, and the
message reaches logs and MCP clients.
"""

from __future__ import annotations

import re
from typing import Any

from src.exceptions import UnifiMCPError

# A MongoDB ObjectId, which is what the controller uses as `_id` for every
# object this server addresses by path (networks, WLANs, port forwards, routes,
# user groups, devices, clients, admins, and the V2 firewall policies, QoS
# rules and traffic routes).
_OBJECT_ID = re.compile(r"[0-9a-fA-F]{24}")

# Site slugs the controller generates are 8 lowercase alphanumerics, plus the
# literal `default`. Underscore and hyphen are tolerated for hand-made slugs.
_SITE_SLUG = re.compile(r"[A-Za-z0-9_-]{1,64}")

# Settings sections are lowercase keys such as `snmp`, `mgmt`, `super_mgmt`.
_SETTINGS_SECTION = re.compile(r"[a-z][a-z0-9_]{0,63}")

# Report endpoints this controller serves (see stats_manager): `hourly.dev`
# and `hourly.sta` answer HTTP 500 and are deliberately absent.
KNOWN_REPORTS = frozenset(
    f"{scale}.{target}" for scale in ("5minutes", "hourly", "daily") for target in ("site", "ap", "user")
)

# Never legitimate in the path part of a controller request. `%` is refused
# rather than decoded because yarl collapses `%2e%2e` exactly like `..`; `;`
# because Tomcat strips path parameters before resolving dot segments.
_FORBIDDEN_PATH_CHARS = re.compile(r"[%;\\#\s\x00-\x1f\x7f]")

OBJECT_ID_EXPECTED = "a 24-character hexadecimal controller ObjectId (the _id returned by the matching list tool)"


class InvalidIdentifierError(UnifiMCPError, ValueError):
    """A value would not address the resource it names once placed in a request path.

    HTTP Status: 400 Bad Request
    Error Code: INVALID_IDENTIFIER
    """

    def __init__(self, kind: str, expected: str):
        super().__init__(
            error_code="INVALID_IDENTIFIER",
            message=(
                f"Invalid {kind} identifier: expected {expected}. "
                "The request was refused before anything was sent to the UniFi Controller."
            ),
            http_status=400,
            details={"kind": kind, "expected": expected},
        )


def _match(pattern: re.Pattern[str], value: Any, kind: str, expected: str) -> str:
    # fullmatch, not `^...$`: `$` also matches before a trailing newline.
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidIdentifierError(kind, expected)
    return value


def object_id(value: Any, kind: str) -> str:
    """Return `value` if it is a controller ObjectId, else raise InvalidIdentifierError."""
    return _match(_OBJECT_ID, value, kind, OBJECT_ID_EXPECTED)


def site_slug(value: Any) -> str:
    """Return `value` if it can be the `<site>` segment of `/api/s/<site>/...`."""
    return _match(_SITE_SLUG, value, "site", "a site slug such as 'default' (the name field of unifi_list_sites)")


def settings_section(value: Any) -> str:
    """Return `value` if it is a settings section key such as `snmp`."""
    return _match(_SETTINGS_SECTION, value, "settings section", "a lowercase section key such as 'snmp'")


def report_name(value: Any) -> str:
    """Return `value` if it is one of the report endpoints in KNOWN_REPORTS."""
    if not isinstance(value, str) or value not in KNOWN_REPORTS:
        raise InvalidIdentifierError("report", f"one of {', '.join(sorted(KNOWN_REPORTS))}")
    return value


def is_safe_request_path(path: Any) -> bool:
    """Whether a URL parser would send `path` to the resource it names.

    A query string is allowed -- `/stat/alarm?archived=true` is sent today --
    but the path part before it may not contain dot segments,
    percent-encoding, path parameters, backslashes, whitespace, control
    characters or a fragment.
    """
    if not isinstance(path, str) or "#" in path:
        return False
    path_part = path.split("?", 1)[0]
    if _FORBIDDEN_PATH_CHARS.search(path_part):
        return False
    return not any(segment in (".", "..") for segment in path_part.split("/"))


def check_request_path(path: Any) -> None:
    """Refuse a controller request path that :func:`is_safe_request_path` rejects."""
    if not is_safe_request_path(path):
        raise InvalidIdentifierError(
            "request path", "a controller path without dot segments, encoded characters or parameters"
        )
