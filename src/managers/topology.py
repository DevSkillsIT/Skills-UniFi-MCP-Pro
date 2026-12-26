"""What hangs off what: which switch port feeds each UniFi device.

Two records say it and neither is complete. A device names its parent in
`uplink` or `last_uplink`, often without the port. The switch lists who it hears
over LLDP on each port, but only for devices that announce themselves. Read
together they place most of the fleet; what neither settles stays unknown rather
than guessed.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def _mac(value: Any) -> str:
    return str(value or "").strip().lower()


def device_label(device: Dict[str, Any]) -> str:
    return str(device.get("name") or device.get("model") or device.get("mac") or "unknown device")


def _parent(device: Dict[str, Any]) -> Tuple[str, Optional[int]]:
    """(parent MAC, port on the parent) as the device itself reports them."""
    for key in ("uplink", "last_uplink"):
        uplink = device.get(key)
        if isinstance(uplink, dict) and uplink.get("uplink_mac"):
            port = uplink.get("uplink_remote_port")
            return _mac(uplink["uplink_mac"]), port if isinstance(port, int) else None
    return "", None


def _heard(switch: Dict[str, Any]) -> Dict[str, int]:
    """{neighbour MAC: port} from the switch's LLDP table."""
    return {
        _mac(row.get("chassis_id")): row["local_port_idx"]
        for row in switch.get("lldp_table") or []
        if isinstance(row, dict) and isinstance(row.get("local_port_idx"), int) and row.get("chassis_id")
    }


def _port_number(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def link_groups(switch: Dict[str, Any]) -> List[set]:
    """The switch's aggregated links, each as the set of its ports: what one member does, all do."""
    entries = [*(switch.get("port_table") or []), *(switch.get("port_overrides") or [])]
    groups: List[set] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        port = _port_number(entry.get("port_idx"))
        link = {port, _port_number(entry.get("aggregated_by"))}
        link.update(_port_number(member) for member in entry.get("aggregate_members") or [])
        count = _port_number(entry.get("aggregate_num_ports"))
        if port is not None and count and entry.get("op_mode") == "aggregate":
            link.update(range(port, port + count))
        link.discard(None)
        if len(link) < 2:
            continue
        for group in [g for g in groups if g & link]:
            groups.remove(group)
            link |= group
        groups.append(link)
    return groups


def own_uplink_ports(switch: Dict[str, Any]) -> List[int]:
    """Ports the switch reaches the controller through; empty when nothing says which.

    The port table marks one port, and only while the switch is online. The uplink
    record keeps the port of a switch that is offline, LLDP hears the parent on it,
    and when it is an aggregated link every member carries it.
    """
    table = [p for p in switch.get("port_table") or [] if isinstance(p, dict)]
    ports = {_port_number(p.get("port_idx")) for p in table if p.get("is_uplink")}
    recorded = [_port_number((switch.get(key) or {}).get("port_idx")) for key in ("uplink", "last_uplink")]
    ports.add(next((port for port in recorded if port is not None), None))
    ports.add(_heard(switch).get(_parent(switch)[0]))
    for group in link_groups(switch):
        if group & ports:
            ports |= group
    # A record naming a port the switch does not have settles nothing.
    existing = {_port_number(p.get("port_idx")) for p in table}
    return sorted(port for port in ports if port is not None and (not existing or port in existing))


def fed_ports(switch: Dict[str, Any], devices: List[Dict[str, Any]]) -> Dict[int, List[str]]:
    """{port: names of the UniFi devices reached through it}, without the switch's own uplink."""
    me, heard, own = _mac(switch.get("mac")), _heard(switch), own_uplink_ports(switch)
    fed: Dict[int, List[str]] = {}
    for device in devices:
        mac = _mac(device.get("mac"))
        if mac == me:
            continue
        parent, port = _parent(device)
        if parent != me or port is None:
            port = heard.get(mac)
        if port is not None and port not in own:
            fed.setdefault(port, []).append(device_label(device))
    for group in link_groups(switch):
        names = [name for port in sorted(group) for name in fed.get(port, [])]
        if names:
            fed.update({port: names for port in group})
    return fed


def unplaced_children(switch: Dict[str, Any], devices: List[Dict[str, Any]]) -> List[str]:
    """Devices that name this switch as parent but whose port nothing settles."""
    me, heard = _mac(switch.get("mac")), _heard(switch)
    return [
        device_label(d)
        for d in devices
        if _parent(d) == (me, None) and me and _mac(d.get("mac")) not in heard
    ]


def uplink_view(device: Dict[str, Any], devices: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Where a device is plugged in: `{"device": name, "port": n}`, or None when unknown."""
    mac = _mac(device.get("mac"))
    parent_mac, port = _parent(device)
    parent = next((d for d in devices if parent_mac and _mac(d.get("mac")) == parent_mac), None)
    if parent is None:
        # The device does not say; a switch may still hear it on a port that is not the switch's own uplink.
        for other in devices:
            heard_on = _heard(other).get(mac)
            # One that names this device as its parent hears it from below.
            if heard_on is None or _mac(other.get("mac")) == mac or _parent(other)[0] == mac:
                continue
            if heard_on not in own_uplink_ports(other):
                return {"device": device_label(other), "port": heard_on}
        return {"device": "not a UniFi device", "mac": parent_mac} if parent_mac else None
    if port is None:
        port = _heard(parent).get(mac)
    view: Dict[str, Any] = {"device": device_label(parent), "port": port}
    if (device.get("uplink") or {}).get("type") == "wireless":
        view["wireless"] = True
    return {k: v for k, v in view.items() if v is not None}
