"""Event log and alarm operations on the UniFi Network controller.

Every method takes an explicit `site` and never mutates connection state.

Current controllers keep the log in the V2 API (`/system-log/all` and
`/system-log/critical`); UniFi Network 10.5.67 answers 404 for the older
`/stat/event` and `/stat/alarm` on every site. The V2 log is asked first and the
older paths are used only when it answers 404. When neither is served the result
is `EndpointNotServedError`, never an empty list, because "this controller has
no event API" and "this site had no events" are different answers and a caller
that cannot tell them apart will report silence as calm.
"""

from __future__ import annotations

import logging
import re
import time
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from aiounifi.errors import ResponseError

from src.exceptions import UnifiMCPError
from src.utils.mac import as_mac

from .base_manager import SiteScopedManager

logger = logging.getLogger("unifi-network-mcp")

# The controller refuses a larger page outright.
MAX_EVENT_ROWS = 3000

# The V2 log pages by number and takes at most this many rows per page.
LOG_PAGE_ROWS = 100
LOG_CATEGORIES = {
    "CLIENT_DEVICES": "Clients connecting, disconnecting and roaming",
    "UNIFI_DEVICES": "Devices going offline, reconnecting, changing channel or meshing",
    "UNIFI_ETHERNET_PORTS": "Switch port faults: loops, storms, SFP errors",
    "POWER": "PoE and power supply events",
    "SECURITY": "Firewall, intrusion and rogue access point events",
    "INTERNET_AND_WAN": "Internet outage, failover and performance",
    "SOFTWARE_UPDATES": "Firmware updates",
    "VPN": "VPN clients and tunnels",
    "AUDIT": "Administrator activity; returned only when asked for by name",
}
LOG_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "VERY_HIGH")
ALARM_SEVERITIES = ("HIGH", "VERY_HIGH")
# How far back, and over how many rows, the event types in use are collected.
EVENT_TYPE_HOURS = 168
EVENT_TYPE_ROWS = 1000

_PLACEHOLDER = re.compile(r"\{([A-Z0-9_]+)\}")
_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_CLIENT_ROLES = ("SRC_CLIENT", "CLIENT", "DST_CLIENT")
_DEVICE_ROLES = ("DEVICE", "SRC_DEVICE", "AP", "GATEWAY")


def _label(actor: Any) -> Optional[str]:
    if not isinstance(actor, dict):
        return None
    return next((str(actor[k]) for k in ("name", "hostname", "id") if actor.get(k)), None)


def _actor(parameters: Dict[str, Any], roles: Tuple[str, ...]) -> Optional[Dict[str, Any]]:
    """Name, MAC and address of the first of `roles` the event carries, all from the same actor."""
    found = next((parameters[r] for r in roles if isinstance(parameters.get(r), dict)), None)
    if found is None:
        return None
    mac = found.get("id")
    view = {"name": _label(found), "mac": mac if isinstance(mac, str) and _MAC.match(mac) else None, "ip": found.get("ip")}
    return {k: v for k, v in view.items() if v}


def event_view(row: Dict[str, Any]) -> Dict[str, Any]:
    """One log entry as a reader needs it.

    The V2 log stores a sentence with `{ROLE}` placeholders and the actors in a
    separate map. A placeholder with no actor is left as it is, so an unknown
    role shows as such instead of leaving a hole in the sentence. A row from the
    older API has none of this and is returned untouched.
    """
    if "message_raw" not in row and "title_raw" not in row:
        return row
    parameters = row.get("parameters") if isinstance(row.get("parameters"), dict) else {}
    template = str(row.get("message_raw") or row.get("title_raw") or "")
    stamp = row.get("timestamp")
    view: Dict[str, Any] = {
        "id": row.get("id"),
        "time": datetime.fromtimestamp(stamp / 1000).astimezone().isoformat(timespec="seconds")
        if isinstance(stamp, (int, float))
        else None,
        "type": row.get("key") or row.get("event"),
        "category": row.get("category"),
        "severity": row.get("severity"),
        "message": _PLACEHOLDER.sub(lambda m: _label(parameters.get(m.group(1))) or m.group(0), template),
        "client": _actor(parameters, _CLIENT_ROLES),
        "device": _actor(parameters, _DEVICE_ROLES),
    }
    group = parameters.get("DEVICES")
    members = group.get("devices") if isinstance(group, dict) else None
    if isinstance(members, list):
        view["affected_devices"] = [_label(m) or "unknown" for m in members]
    return {k: v for k, v in view.items() if v is not None}


class EndpointNotServedError(UnifiMCPError):
    """The controller answered 404 for a path the operation depends on.

    Carries the method, path and site so the caller can name the missing
    capability instead of inferring it from an empty result.
    """

    def __init__(self, method: str, path: str, site: str, original_error: str = ""):
        super().__init__(
            error_code="ENDPOINT_NOT_SERVED",
            message=(
                f"This controller does not serve {method.upper()} {path} (HTTP 404). "
                "The result is unknown, not empty."
            ),
            http_status=501,
            details={
                "method": method.upper(),
                "path": path,
                "site": site,
                "controller_status": 404,
                "original_error": original_error,
            },
        )

    @staticmethod
    def matches(error: Exception) -> bool:
        """True when aiounifi reported HTTP 404 for the requested path.

        aiounifi collapses the HTTP status into the exception text, so the
        status is only recoverable as a string. The literal it formats is
        "Call <url> received 404 Not Found"; matching the whole phrase keeps a
        URL that merely contains "404" from being read as a missing endpoint,
        and keeps the 429 that shares this exception type out.
        """
        return isinstance(error, ResponseError) and "received 404" in str(error)


class EventManager(SiteScopedManager):
    """Manages event log and alarm operations on the UniFi Controller."""

    def __init__(self, connection_manager):
        super().__init__(connection_manager)
        # V2 log paths this controller lacks, learnt when the older path answered in their place.
        self._older_api: set[str] = set()

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    @staticmethod
    def _log_page(response: Any, path: str) -> Tuple[List[Dict[str, Any]], Optional[int], Optional[int]]:
        """(rows, total rows, total pages) of one V2 log page.

        `/system-log/critical` answers a bare list of rows, with no totals; it
        alone does. Any other shape is an error: read as empty it would say
        nothing happened.
        """
        body = response[0] if isinstance(response, list) and len(response) == 1 else response
        if isinstance(body, dict) and isinstance(body.get("data"), list):
            return body["data"], body.get("total_element_count"), body.get("total_page_count")
        bare = path == "/system-log/critical" and isinstance(response, list)
        if bare and all(isinstance(r, dict) and ("key" in r or "event" in r) for r in response):
            return response, None, None
        raise UnifiMCPError(
            error_code="UNEXPECTED_RESPONSE",
            message=f"The controller answered {path} in a format this server does not know. The result is unknown, not empty.",
            http_status=502,
            details={"path": path},
        )

    async def _log(
        self,
        path: str,
        hours: int,
        limit: int,
        start: int,
        site: Optional[str],
        categories: List[str],
        severities: List[str],
        **filters: Any,
    ) -> Optional[Dict[str, Any]]:
        """Read the V2 log newest first; None when this controller does not serve it."""
        if hours < 1:
            raise ValueError("within_hours must be 1 or more.")
        if start + limit > MAX_EVENT_ROWS:
            raise ValueError(f"The log is read up to {MAX_EVENT_ROWS} events. Shorten within_hours or add a filter.")
        if path in self._older_api:
            return None
        now = int(time.time() * 1000)
        size = min(start + limit, LOG_PAGE_ROWS)
        payload: Dict[str, Any] = {
            # Fixed for every page, so an event arriving meanwhile does not shift them.
            "timestampFrom": now - hours * 3_600_000,
            "timestampTo": now,
            "categories": categories,
            "severities": severities,
            "searchText": "",
            "pageSize": size,
            **filters,
        }
        # The GENERAL view leaves administrator activity out.
        if "AUDIT" not in categories:
            payload["type"] = "GENERAL"
        # Read from the first page whatever `start` is: a page can come back shorter
        # than asked, so a page number does not say how many rows precede it.
        rows: List[Dict[str, Any]] = []
        seen: set[Any] = set()
        page, total, complete = 0, None, False
        while len(rows) < start + limit and not complete:
            try:
                response = await self._request_v2("post", path, {**payload, "pageNumber": page}, site=site)
            except Exception as e:
                if EndpointNotServedError.matches(e):
                    return None
                logger.error(f"Error reading {path} (site={self._target_site(site)}): {e}")
                raise
            batch, total, pages = self._log_page(response, path)
            fresh = [r for r in batch if r.get("id") is None or r["id"] not in seen]
            seen.update(r.get("id") for r in fresh)
            rows.extend(fresh)
            page += 1
            if isinstance(pages, int):
                complete = page >= pages
            elif isinstance(total, int):
                complete = not fresh or len(rows) >= total
            else:
                complete = not fresh or len(batch) < size
        if total is None and complete:
            total = len(rows)
        return {"rows": [event_view(r) for r in rows[start : start + limit]], "total": total, "older_api": False}

    async def read_events(
        self,
        within: int = 24,
        limit: int = 50,
        start: int = 0,
        event_type: Optional[str] = None,
        categories: Optional[List[str]] = None,
        severities: Optional[List[str]] = None,
        search: Optional[str] = None,
        site: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Events newest first, as `{"rows": [...], "total": n, "older_api": bool}`.

        `total` is None when the controller does not say how many there are.

        Args:
            within: Hours to look back.
            limit: Rows to return, capped at MAX_EVENT_ROWS.
            start: Rows to skip.
            event_type: Exact event type, as `event_types` lists them.
            categories: Names from LOG_CATEGORIES. All but AUDIT by default.
            severities: Names from LOG_SEVERITIES. All by default.
            search: Text in the event, such as a client, device or SSID name or a MAC.
                The older API takes none of the last three filters.
            site: Site slug or whitelisted display name.

        Raises:
            ValueError: A filter names something the log does not have.
            EndpointNotServedError: The controller serves neither event log.
        """
        limit, start = min(max(1, limit), MAX_EVENT_ROWS), max(0, start)
        narrowed = bool(categories or severities or search)
        categories = self._known(categories, LOG_CATEGORIES, "category") or [c for c in LOG_CATEGORIES if c != "AUDIT"]
        severities = self._known(severities, LOG_SEVERITIES, "severity") or list(LOG_SEVERITIES)
        as_given = event_type
        event_type = (event_type or "").strip().upper() or None
        filters: Dict[str, Any] = {"searchText": as_mac(search)} if search else {}
        if event_type:
            filters["keys"] = [event_type]
        read = await self._log("/system-log/all", within, limit, start, site, categories, severities, **filters)
        if read is None:
            rows = await self.get_events(within=within, limit=limit, start=start, event_type=as_given, site=site)
            self._older_api.add("/system-log/all")
            if narrowed:
                raise ValueError("This controller's older event log has no category, severity or text filter.")
            return {"rows": rows, "total": None, "older_api": True}
        if event_type and event_type.startswith("EVT_") and not read["rows"]:
            raise ValueError(
                f"'{event_type}' is an event name from older controllers. "
                "This one uses names such as DEVICE_UNREACHABLE; unifi_get_event_types lists those in use."
            )
        return read

    async def read_alarms(
        self, within: int = 720, limit: int = 50, archived: bool = False, site: Optional[str] = None
    ) -> Dict[str, Any]:
        """High-severity entries, in the form `read_events` returns.

        The V2 log has no archived state, so `archived` only reaches older controllers.
        """
        limit = min(max(1, limit), MAX_EVENT_ROWS)
        categories = [c for c in LOG_CATEGORIES if c != "AUDIT"]
        read = await self._log("/system-log/critical", within, limit, 0, site, categories, list(ALARM_SEVERITIES))
        if read is None:
            rows = await self.get_alarms(archived=archived, limit=limit, site=site)
            self._older_api.add("/system-log/critical")
            return {"rows": rows, "total": None, "older_api": True}
        return read

    async def event_types(self, site: Optional[str] = None) -> Dict[str, Any]:
        """Event types usable as a filter: those the site logged in the last week, most frequent first.

        Returns:
            `types`, plus how many events were `read` and how many the week holds in `total`.
        """
        read = await self.read_events(within=EVENT_TYPE_HOURS, limit=EVENT_TYPE_ROWS, site=site)
        if read["older_api"]:
            return {"types": self.get_event_type_prefixes(), "read": len(read["rows"]), "total": None}
        seen = Counter((r.get("type"), r.get("category"), r.get("severity")) for r in read["rows"] if r.get("type"))
        types = [
            {"type": kind, "category": category, "severity": severity, "count": n}
            for (kind, category, severity), n in seen.most_common()
        ]
        return {"types": types, "read": len(read["rows"]), "total": read["total"]}

    @staticmethod
    def _known(values: Optional[List[str]], allowed: Any, what: str) -> List[str]:
        """`values` upper-cased, refused when the log has no such name: it would answer an empty list."""
        chosen = [str(v).strip().upper() for v in values or []]
        unknown = [v for v in chosen if v not in allowed]
        if unknown:
            raise ValueError(f"Unknown {what} {', '.join(unknown)}. Use: {', '.join(allowed)}.")
        return chosen

    async def _rows(
        self,
        method: str,
        path: str,
        data: Optional[Dict[str, Any]],
        site: Optional[str],
    ) -> List[Dict[str, Any]]:
        """Read a list endpoint, keeping "unavailable" apart from "empty"."""
        target = self._target_site(site)
        try:
            return await self._list(method, path, data, site=site)
        except Exception as e:
            if EndpointNotServedError.matches(e):
                logger.error(f"{method.upper()} {path} not served by this controller (site={target})")
                raise EndpointNotServedError(method, path, target, str(e)) from e
            logger.error(f"Error reading {path} (site={target}): {e}")
            raise

    async def get_events(
        self,
        within: int = 24,
        limit: int = 100,
        start: int = 0,
        event_type: Optional[str] = None,
        site: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get events from the controller via POST `/stat/event`.

        Args:
            within: Hours to look back.
            limit: Maximum number of events to return, capped at MAX_EVENT_ROWS.
            start: Offset for pagination.
            event_type: Filter for an event type prefix (e.g. 'EVT_SW_').
            site: Site slug or whitelisted display name.

        Raises:
            EndpointNotServedError: The controller does not serve `/stat/event`.
        """
        # Events are time-sensitive, so the cache is deliberately bypassed.
        payload: Dict[str, Any] = {
            "within": within,
            "_limit": min(limit, MAX_EVENT_ROWS),
            "_start": start,
        }
        if event_type:
            payload["type"] = event_type
        return await self._rows("post", "/stat/event", payload, site)

    async def get_alarms(
        self,
        archived: bool = False,
        limit: int = 100,
        site: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get alarms from the controller via GET `/stat/alarm`.

        Args:
            archived: Include alarms already archived.
            limit: Maximum number of alarms to return.
            site: Site slug or whitelisted display name.

        Raises:
            EndpointNotServedError: The controller does not serve `/stat/alarm`.
        """
        path = "/stat/alarm?archived=true" if archived else "/stat/alarm"
        alarms = await self._rows("get", path, None, site)
        return alarms[:limit]

    def get_event_type_prefixes(self) -> List[Dict[str, str]]:
        """Get the known event type prefixes usable as an event filter."""
        return [
            {"prefix": "EVT_SW_", "description": "Switch events"},
            {"prefix": "EVT_AP_", "description": "Access Point events"},
            {"prefix": "EVT_GW_", "description": "Gateway events"},
            {"prefix": "EVT_LAN_", "description": "LAN events"},
            {
                "prefix": "EVT_WU_",
                "description": "WLAN User events (connect/disconnect)",
            },
            {"prefix": "EVT_WG_", "description": "WLAN Guest events"},
            {"prefix": "EVT_IPS_", "description": "IPS/IDS security events"},
            {"prefix": "EVT_AD_", "description": "Admin events"},
            {"prefix": "EVT_DPI_", "description": "Deep Packet Inspection events"},
        ]

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    async def _evtmgr(self, payload: Dict[str, Any], site: Optional[str], action: str, subject: str) -> bool:
        """Send a `/cmd/evtmgr` command and report whether it was accepted.

        A refusal by the controller (`rc: "error"`) is a False with the
        controller's own message in the log; a 404 on the command path is a
        different class of failure and is raised, since no amount of retrying
        will make a missing endpoint accept the command.
        """
        target = self._target_site(site)
        try:
            response = await self._request("post", "/cmd/evtmgr", payload, site=site, return_raw=True)
        except Exception as e:
            if EndpointNotServedError.matches(e):
                logger.error(f"POST /cmd/evtmgr not served by this controller (site={target})")
                raise EndpointNotServedError("post", "/cmd/evtmgr", target, str(e)) from e
            logger.error(f"Error on {action} for {subject} (site={target}): {e}")
            return False

        if not self._succeeded(response):
            message = (response or {}).get("meta", {}).get("msg", "unknown error")
            logger.error(f"{action} refused for {subject} on {target}: {message}")
            return False
        logger.info(f"{action} accepted for {subject} on {target}")
        return True

    async def archive_alarm(self, alarm_id: str, site: Optional[str] = None) -> bool:
        """Archive one alarm, marking it resolved."""
        return await self._evtmgr({"cmd": "archive-alarm", "_id": alarm_id}, site, "archive-alarm", alarm_id)

    async def archive_all_alarms(self, site: Optional[str] = None) -> bool:
        """Archive every active alarm on the site."""
        return await self._evtmgr(
            {"cmd": "archive-all-alarms"}, site, "archive-all-alarms", "all active alarms"
        )
