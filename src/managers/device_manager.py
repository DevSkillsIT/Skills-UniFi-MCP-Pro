"""Device operations on the UniFi Network controller.

`reboot_device`, `adopt_device`, `rename_device` and `upgrade_device` now take
a `site`. They did not before, so the tools that passed one raised `TypeError`,
and a call that did land went to whichever site the shared connection was
pointing at -- a reboot aimed at the wrong site.
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional

from aiounifi.models.device import Device

from src.utils.mac import as_mac
from src.utils.request_paths import InvalidIdentifierError, object_id

from ..exceptions import ControllerRefusedError
from .base_manager import SiteScopedManager, read_modify_write
from .topology import fed_ports, link_groups, own_uplink_ports, unplaced_children

logger = logging.getLogger("unifi-network-mcp")

CACHE_PREFIX_DEVICES = "devices"
SWITCH_TYPES = ("usw", "usk")
# Port settings that cannot interrupt the link.
LABEL_ONLY_PORT_KEYS = frozenset({"name"})
# Settings of one port that reach others.
MULTI_PORT_KEY_PREFIXES = ("aggregate", "lag_", "mirror_")


class DeviceManager(SiteScopedManager):
    """Manages device-related operations on the Unifi Controller."""

    async def get_devices(self, site: Optional[str] = None) -> List[Device]:
        """List adopted devices for the target site."""
        target = self._target_site(site)
        cache_key = f"{CACHE_PREFIX_DEVICES}_{target}"
        async with self._lock_for(cache_key):
            cached: Optional[List[Device]] = self._connection.get_cached(cache_key)
            if cached is not None:
                return cached
            try:
                raw = await self._list("get", "/stat/device", site=site)
            except Exception as e:
                # Propaga: uma lista vazia aqui virava "success: true, devices: []" na
                # ferramenta, indistinguível de um site sem equipamento.
                logger.error(f"Error getting devices (site={target}): {e}")
                raise
            devices = [Device(r) for r in raw]
            self._connection._update_cache(cache_key, devices)
            return devices

    async def get_device_details(self, device_mac: str, site: Optional[str] = None) -> Optional[Device]:
        """Find one device by MAC, _id or name on the target site.

        The tool documents this parameter as "MAC address or device name", so
        matching only on MAC made a documented input silently fail.
        """
        typed = (device_mac or "").strip().lower()
        if not typed:
            return None
        devices = await self.get_devices(site=site)
        for attr, needle in (("mac", as_mac(typed)), ("_id", typed), ("name", typed)):
            for device in devices:
                raw = device.raw if hasattr(device, "raw") else device
                if str(raw.get(attr) or "").lower() == needle:
                    return device
        logger.debug(f"Device {device_mac} not found on site {self._target_site(site)}.")
        return None

    async def _devmgr(self, command: str, device_mac: str, site: Optional[str], extra: Optional[Dict[str, Any]] = None) -> bool:
        """Send a /cmd/devmgr command and verify the controller accepted it."""
        payload: Dict[str, Any] = {"mac": as_mac(device_mac), "cmd": command}
        if extra:
            payload.update(extra)
        try:
            response = await self._request("post", "/cmd/devmgr", payload, site=site, return_raw=True)
            self._require_ok(response, f"{command} device {device_mac}", site)
        except ControllerRefusedError:
            raise
        except Exception as e:
            logger.error(f"Error sending {command} to device {device_mac}: {e}")
            return False
        logger.info(f"{command} accepted for device {device_mac} on {self._target_site(site)}")
        self._connection._invalidate_cache(CACHE_PREFIX_DEVICES)
        return True

    async def reboot_device(self, device_mac: str, site: Optional[str] = None) -> bool:
        """Reboot a device by MAC address."""
        return await self._devmgr("restart", device_mac, site)

    async def adopt_device(self, device_mac: str, site: Optional[str] = None) -> bool:
        """Adopt a device by MAC address."""
        return await self._devmgr("adopt", device_mac, site)

    async def upgrade_device(self, device_mac: str, site: Optional[str] = None) -> bool:
        """Start a firmware upgrade for a device by MAC address."""
        return await self._devmgr("upgrade", device_mac, site)

    async def locate_device(self, device_mac: str, enable: bool = True, site: Optional[str] = None) -> bool:
        """Flash (or stop flashing) a device's locate LED."""
        return await self._devmgr("set-locate" if enable else "unset-locate", device_mac, site)

    async def rename_device(self, device_mac: str, name: str, site: Optional[str] = None) -> bool:
        """Rename a device."""
        try:
            device = await self.get_device_details(device_mac, site=site)
            if not device or "_id" not in device.raw:
                logger.error(f"Cannot rename device {device_mac}: not found on site {self._target_site(site)}.")
                return False
            device_id = device.raw["_id"]
            response = await self._request(
                "put", f"/rest/device/{object_id(device_id, 'device')}", {"name": name}, site=site, return_raw=True
            )
            self._require_ok(response, f"rename device {device_mac}", site)
            logger.info(f"Device {device_mac} renamed to '{name}' on {self._target_site(site)}")
            self._connection._invalidate_cache(CACHE_PREFIX_DEVICES)
            return True
        except (ControllerRefusedError, InvalidIdentifierError):
            raise
        except Exception as e:
            logger.error(f"Error renaming device {device_mac} to '{name}': {e}")
            return False

    async def force_provision(self, device_mac: str, site: Optional[str] = None) -> bool:
        """Send the stored configuration to a device again."""
        return await self._devmgr("force-provision", device_mac, site)

    # --- Radios -----------------------------------------------------------

    # What an operator calls a band, and what the controller calls it.
    RADIO_BANDS = {
        "2.4ghz": "ng",
        "2.4": "ng",
        "ng": "ng",
        "5ghz": "na",
        "5": "na",
        "na": "na",
        "6ghz": "6e",
        "6": "6e",
        "6e": "6e",
    }
    TX_POWER_MODES = ("auto", "low", "medium", "high", "custom")

    async def get_country_channels(self, site: Optional[str] = None) -> Dict[str, Any]:
        """Channels the site's regulatory domain permits, as the controller states them.

        `/stat/current-channel` answers with the country and one list per band and
        channel width (`channels_na_80`, `channels_ng`, and so on). Using it means
        the legal channel set is read from the controller rather than hard-coded
        per country here and going stale.
        """
        try:
            return await self._one("get", "/stat/current-channel", site=site) or {}
        except Exception as e:
            logger.error(f"Error reading permitted channels (site={self._target_site(site)}): {e}")
            return {}

    @staticmethod
    def _permitted_channels(country: Dict[str, Any], radio: str, width: Optional[int]) -> List[int]:
        """The channel list for one band at one width, narrowest match first.

        A wider channel occupies more spectrum, so the controller publishes a
        separate, shorter list per width: 5GHz permits 24 channels at 20MHz but
        only 16 at 160MHz. Validating against the plain band list would accept a
        channel the radio cannot actually centre on at the chosen width.
        """
        if width and width != 20:
            by_width = country.get(f"channels_{radio}_{width}")
            if isinstance(by_width, list) and by_width:
                return [c for c in by_width if isinstance(c, int)]
        plain = country.get(f"channels_{radio}")
        return [c for c in plain if isinstance(c, int)] if isinstance(plain, list) else []

    @read_modify_write
    async def set_radio_config(
        self,
        device_mac: str,
        band: str,
        channel: Optional[Any] = None,
        channel_width: Optional[int] = None,
        tx_power_mode: Optional[str] = None,
        tx_power_dbm: Optional[int] = None,
        site: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Set channel, channel width and transmit power on one radio of an AP.

        Args:
            device_mac: MAC, `_id` or name of the access point.
            band: "2.4GHz", "5GHz" or "6GHz" (the controller's `ng`/`na`/`6e`
                are accepted too).
            channel: A channel number, or "auto" to hand the choice back to the
                controller.
            channel_width: 20, 40, 80, 160 or 320 MHz.
            tx_power_mode: auto, low, medium, high, or custom.
            tx_power_dbm: Required when `tx_power_mode` is "custom", and bounded
                by the radio's own `min_txpower`/`max_txpower`.
            site: Site slug or display name.

        Returns:
            A dict with the radio's state before and after, and the fields that
            changed. Raises ValueError for an input the radio or the regulatory
            domain does not permit, so a rejected setting is refused here rather
            than by the controller after the AP has already been told to
            re-provision.
        """
        radio_code = self.RADIO_BANDS.get(str(band).strip().lower())
        if not radio_code:
            raise ValueError(
                f"Unknown band '{band}'. Use one of: 2.4GHz, 5GHz, 6GHz."
            )

        device = await self.get_device_details(device_mac, site=site)
        if not device:
            raise ValueError(f"No device matched '{device_mac}' on site {self._target_site(site)}.")

        raw = device.raw if hasattr(device, "raw") else device
        if not str(raw.get("type") or "").startswith("uap"):
            raise ValueError(
                f"Device '{raw.get('name') or device_mac}' is a {raw.get('type')}, which has no radios. "
                "Radio settings apply to access points."
            )

        radio_table = [dict(r) for r in (raw.get("radio_table") or []) if isinstance(r, dict)]
        target = next((r for r in radio_table if r.get("radio") == radio_code), None)
        if target is None:
            available = sorted({r.get("radio") for r in radio_table if r.get("radio")})
            raise ValueError(
                f"This access point has no {band} radio. It has: {', '.join(available) or 'none'}."
            )

        before = {
            "channel": target.get("channel"),
            "channel_width_mhz": target.get("ht"),
            "tx_power_mode": target.get("tx_power_mode"),
            "tx_power_dbm": target.get("tx_power"),
        }

        effective_width = channel_width if channel_width is not None else target.get("ht")

        if channel_width is not None:
            if not isinstance(channel_width, int) or channel_width not in (20, 40, 80, 160, 320):
                raise ValueError("channel_width must be one of 20, 40, 80, 160, 320 (MHz).")
            target["ht"] = channel_width

        if channel is not None:
            if isinstance(channel, str) and channel.strip().lower() == "auto":
                target["channel"] = "auto"
            else:
                try:
                    channel_number = int(channel)
                except (TypeError, ValueError):
                    raise ValueError(f"channel must be a number or 'auto', not {channel!r}.") from None
                country = await self.get_country_channels(site=site)
                permitted = self._permitted_channels(country, radio_code, effective_width)
                if permitted and channel_number not in permitted:
                    raise ValueError(
                        f"Channel {channel_number} is not permitted on {band} at "
                        f"{effective_width}MHz in {country.get('name') or 'this regulatory domain'}. "
                        f"Permitted: {permitted}."
                    )
                target["channel"] = channel_number

        if tx_power_mode is not None:
            mode = str(tx_power_mode).strip().lower()
            if mode not in self.TX_POWER_MODES:
                raise ValueError(f"tx_power_mode must be one of: {', '.join(self.TX_POWER_MODES)}.")
            target["tx_power_mode"] = mode
            if mode != "custom":
                target.pop("tx_power", None)

        if tx_power_dbm is not None:
            if target.get("tx_power_mode") != "custom":
                raise ValueError(
                    "tx_power_dbm applies only when tx_power_mode is 'custom'. "
                    "Set tx_power_mode='custom' in the same call."
                )
            low = target.get("min_txpower")
            high = target.get("max_txpower")
            if isinstance(low, int) and isinstance(high, int) and not (low <= tx_power_dbm <= high):
                raise ValueError(
                    f"tx_power_dbm {tx_power_dbm} is outside what this radio supports ({low}-{high} dBm)."
                )
            target["tx_power"] = tx_power_dbm

        after = {
            "channel": target.get("channel"),
            "channel_width_mhz": target.get("ht"),
            "tx_power_mode": target.get("tx_power_mode"),
            "tx_power_dbm": target.get("tx_power"),
        }
        changed = {k: {"from": before[k], "to": after[k]} for k in after if before[k] != after[k]}
        if not changed:
            return {"changed": {}, "before": before, "after": after, "applied": False,
                    "note": "Every requested value already matched; nothing was sent to the controller."}

        device_id = raw.get("_id")
        response = await self._request(
            "put", f"/rest/device/{object_id(device_id, 'device')}", {"radio_table": radio_table}, site=site, return_raw=True
        )
        self._require_ok(response, f"change the {band} radio of '{raw.get('name') or device_mac}'", site)
        self._connection._invalidate_cache(CACHE_PREFIX_DEVICES)
        logger.info(f"Radio {radio_code} of {device_mac} changed on {self._target_site(site)}: {changed}")
        def holds(d: Dict[str, Any]) -> bool:
            return any(
                r.get("radio") == radio_code and all(r.get(k) == target.get(k) for k in ("channel", "ht", "tx_power_mode"))
                for r in (d.get("radio_table") or [])
            )

        result = {"changed": changed, "before": before, "after": after, "applied": True}
        if not holds(await self._settled(device_mac, site, holds)):
            result["confirmed"] = False
            result["note"] = (
                "The controller accepted the change but the access point does not show it yet. "
                "Read the device again before relying on it."
            )
        return result

    # --- Switch ports -----------------------------------------------------

    # A device write is visible on /stat/device only after the controller
    # refreshes it; the PUT response body does not carry the stored object. A
    # read taken immediately reports a successful write as failed.
    WRITE_SETTLE_SECONDS = 1.0
    WRITE_SETTLE_TRIES = 10

    async def _settled(self, device_mac: str, site: Optional[str], done) -> Dict[str, Any]:
        """Re-read the device until `done(raw)` or the tries run out; return the last read."""
        raw: Dict[str, Any] = {}
        for _ in range(self.WRITE_SETTLE_TRIES):
            await asyncio.sleep(self.WRITE_SETTLE_SECONDS)
            device = await self.get_device_details(device_mac, site=site)
            raw = (device.raw if hasattr(device, "raw") else device) or {}
            if done(raw):
                break
        return raw

    async def _switch(self, device_mac: str, site: Optional[str]) -> Dict[str, Any]:
        device = await self.get_device_details(device_mac, site=site)
        if not device:
            raise ValueError(f"No device matched '{device_mac}' on site {self._target_site(site)}.")
        raw = device.raw if hasattr(device, "raw") else device
        if not str(raw.get("type") or "").startswith(SWITCH_TYPES):
            raise ValueError(f"Device '{raw.get('name') or device_mac}' is a {raw.get('type')}, which has no switch ports.")
        return raw

    async def port_dependents(self, switch: Dict[str, Any], port_idx: int, site: Optional[str] = None) -> Dict[str, Any]:
        """What stops working if this port does.

        Returns:
            `is_uplink`, None when the switch does not say which port that is;
            the names of the UniFi devices `feeds` lists behind the port; and
            `unplaced`: devices on this switch whose port is unknown, so any port
            may be theirs.
        """
        devices = [d.raw if hasattr(d, "raw") else d for d in await self.get_devices(site=site)]
        uplinks = own_uplink_ports(switch)
        return {
            "is_uplink": port_idx in uplinks if uplinks else None,
            "feeds": fed_ports(switch, devices).get(port_idx, []),
            "unplaced": unplaced_children(switch, devices),
        }

    @staticmethod
    def _refuse_uplink(switch: Dict[str, Any], port_idx: int, dependents: Dict[str, Any]) -> None:
        """The switch reaches the controller through this port: a wrong change could not be undone from here."""
        if dependents["is_uplink"] is None:
            raise ValueError(
                f"'{switch.get('name') or switch.get('mac')}' does not say which port is its uplink, so port {port_idx} "
                "may be the one that keeps it reachable. Nothing was changed. Make this change on site."
            )
        if dependents["is_uplink"]:
            raise ValueError(
                f"Port {port_idx} is the uplink of '{switch.get('name') or switch.get('mac')}'. Interrupting it would cut "
                "the switch, and everything behind it, off from the controller, with no way to undo it remotely. "
                "Nothing was changed. Make this change on site."
            )

    @staticmethod
    def _refuse_other_ports(switch: Dict[str, Any], port_idx: int, settings: Dict[str, Any]) -> None:
        """A setting that moves the change to another port would pass the checks made for this one."""
        if settings.get("port_idx", port_idx) != port_idx:
            raise ValueError(f"port_settings names port {settings['port_idx']} but port_idx is {port_idx}. Nothing was changed.")
        reaching = [k for k in settings if k.startswith(MULTI_PORT_KEY_PREFIXES)]
        linked = any(port_idx in group for group in link_groups(switch))
        if settings.get("op_mode") not in (None, "switch") or (linked and "op_mode" in settings):
            reaching.append("op_mode")
        if reaching:
            raise ValueError(
                f"{', '.join(reaching)} would change other ports too (link aggregation or mirroring), which this tool "
                "cannot check for safety. Nothing was changed. Use the UniFi interface."
            )

    @read_modify_write
    async def power_cycle_port(self, device_mac: str, port_idx: int, site: Optional[str] = None) -> Dict[str, Any]:
        """Cut and restore PoE on one port, restarting whatever it powers.

        Raises:
            ValueError: The port does not exist, has no PoE to cycle, or is the switch's uplink.
        """
        switch = await self._switch(device_mac, site)
        port = next((p for p in switch.get("port_table") or [] if p.get("port_idx") == port_idx), None)
        if port is None:
            raise ValueError(f"This switch has no port {port_idx}.")
        if not port.get("port_poe") or port.get("poe_mode") == "off":
            reason = "has PoE turned off" if port.get("port_poe") else "does not supply PoE"
            raise ValueError(f"Port {port_idx} {reason}, so there is no power to cycle.")
        dependents = await self.port_dependents(switch, port_idx, site)
        self._refuse_uplink(switch, port_idx, dependents)
        accepted = await self._devmgr("power-cycle", switch["mac"], site, {"port_idx": port_idx})
        return {
            "accepted": accepted,
            "port_idx": port_idx,
            "restarted": dependents["feeds"],
            "maybe_restarted": dependents["unplaced"],
            "was_powering": bool(port.get("poe_enable")),
        }

    async def get_port_overrides(self, device_mac: str, site: Optional[str] = None) -> List[Dict[str, Any]]:
        """Per-port configuration currently overriding the switch defaults."""
        device = await self.get_device_details(device_mac, site=site)
        if not device:
            return []
        raw = device.raw if hasattr(device, "raw") else device
        return [o for o in (raw.get("port_overrides") or []) if isinstance(o, dict)]

    @read_modify_write
    async def set_port_override(
        self,
        device_mac: str,
        port_idx: int,
        settings: Dict[str, Any],
        site: Optional[str] = None,
        allow_connected_device: bool = False,
    ) -> Dict[str, Any]:
        """Change the configuration of one switch port.

        The controller replaces the whole `port_overrides` array on write, so
        the existing entries are read, the one for this port is merged or
        appended, and the complete array is sent back. Sending only the changed
        port would silently clear every other port's configuration.

        Beyond renaming, the switch's own uplink is never changed, and a port
        that feeds another UniFi device only with `allow_connected_device`.

        Args:
            device_mac: MAC, `_id` or name of the switch.
            port_idx: Physical port number, as printed on the device.
            settings: Fields to set on that port, for example `name`,
                `poe_mode` ("auto", "off", "pasv24", "passthrough"), `enable`,
                `native_networkconf_id` (the untagged VLAN), `portconf_id`
                (a port profile), `isolation`, `autoneg`, `speed`.
            site: Site slug or display name.

        Returns:
            The port's configuration before and after, the fields that changed,
            and whether the controller is holding each one.
        """
        raw = await self._switch(device_mac, site)
        ports = raw.get("port_table") or []
        valid = {p.get("port_idx") for p in ports if isinstance(p, dict)}
        if valid and port_idx not in valid:
            raise ValueError(
                f"This switch has no port {port_idx}. It has: {sorted(v for v in valid if v is not None)}."
            )

        self._refuse_other_ports(raw, port_idx, settings)
        if set(settings) - LABEL_ONLY_PORT_KEYS - {"port_idx"}:
            dependents = await self.port_dependents(raw, port_idx, site)
            self._refuse_uplink(raw, port_idx, dependents)
            at_risk = [f"feeds {', '.join(dependents['feeds'])}"] if dependents["feeds"] else []
            if dependents["unplaced"]:
                at_risk.append(f"may be the port of {', '.join(dependents['unplaced'])}, on this switch at an unknown port")
            if at_risk and not allow_connected_device:
                raise ValueError(
                    f"Port {port_idx} {' and '.join(at_risk)}, which may go offline with this change. "
                    "Nothing was changed. Tell the user, and repeat with allow_connected_device=true if they agree."
                )

        overrides = [dict(o) for o in (raw.get("port_overrides") or []) if isinstance(o, dict)]
        target = next((o for o in overrides if o.get("port_idx") == port_idx), None)
        before = dict(target) if target else {"port_idx": port_idx}
        if target is None:
            target = {"port_idx": port_idx}
            overrides.append(target)
        target.update(settings)

        response = await self._request(
            "put", f"/rest/device/{object_id(raw.get('_id'), 'device')}", {"port_overrides": overrides}, site=site, return_raw=True
        )
        self._require_ok(response, f"configure port {port_idx} of '{raw.get('name') or device_mac}'", site)
        self._connection._invalidate_cache(CACHE_PREFIX_DEVICES)

        def port(raw: Dict[str, Any]) -> Dict[str, Any]:
            overrides = raw.get("port_overrides") or []
            return next((o for o in overrides if isinstance(o, dict) and o.get("port_idx") == port_idx), {})

        stored = port(
            await self._settled(device_mac, site, lambda raw: all(port(raw).get(k) == v for k, v in settings.items()))
        )
        applied = {k: stored.get(k) for k, v in settings.items() if stored.get(k) == v}
        ignored = [
            {"field": k, "requested": v, "stored": stored.get(k)}
            for k, v in settings.items()
            if stored.get(k) != v
        ]
        return {
            "port_idx": port_idx,
            "before": before,
            "after": stored,
            "applied": applied,
            "ignored": ignored,
        }
