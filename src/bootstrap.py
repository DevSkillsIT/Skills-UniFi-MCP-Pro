# ruff: noqa: E402
from __future__ import annotations

"""Bootstrap utilities for the UniFi‑Network MCP server.

This module consolidates:
• environment loading
• logging configuration
• configuration loading / validation

Importing it early guarantees deterministic side‑effects (env + logging) and
exposes a `load_config()` helper that the rest of the codebase can share.
"""

import importlib.resources
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Set, Awaitable, Callable, List

from dotenv import load_dotenv
from omegaconf import OmegaConf

from src.utils.secrets import redact_secrets

# ---------------------------------------------------------------------------
# Environment & logging
# ---------------------------------------------------------------------------

load_dotenv()


LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
DEFAULT_LOG_LEVEL = os.getenv("UNIFI_MCP_LOG_LEVEL", "INFO").upper()


def setup_logging(level: str | None = None) -> logging.Logger:
    """Configure root logger once and return the project logger."""
    chosen_level = getattr(logging, (level or DEFAULT_LOG_LEVEL), logging.INFO)

    root_logger = logging.getLogger()
    # Skip re‑adding handlers when running reload in dev
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        root_logger.addHandler(handler)
    root_logger.setLevel(chosen_level)

    # At DEBUG aiounifi prints request and response bodies: the controller password
    # on login and every passphrase read or written.
    logging.getLogger("aiounifi").setLevel(max(chosen_level, logging.INFO))

    return logging.getLogger("unifi-network-mcp")


logger = setup_logging()

# ---------------------------------------------------------------------------
# Site configuration helpers -------------------------------------------------
# ---------------------------------------------------------------------------


def parse_allowed_sites_ordered(env_value: str) -> Optional[List[str]]:
    """
    Parse UNIFI_SITE / UNIFI_ALLOWED_SITES into a whitelist, order preserved.

    Order matters: it decides the default site when UNIFI_DEFAULT_SITE is not
    set. The previous implementation returned a `set` and then took
    `next(iter(...))`, so the default site was whatever the hash seed happened
    to yield -- measured as three different sites across five interpreter
    starts on the same .env. Every tool called without an explicit `site` then
    hit a site chosen at random, and that choice changed on every restart.

    Rules:
    - "ALL" (any casing) or empty => None (all sites allowed)
    - Comma-separated list => list of stripped values, duplicates removed,
      original order kept
    """
    if not env_value or env_value.strip().upper() == "ALL":
        return None
    seen: Set[str] = set()
    ordered: List[str] = []
    for raw in env_value.split(","):
        value = raw.strip()
        if value and value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def parse_allowed_sites(env_value: str) -> Optional[Set[str]]:
    """Set form of the whitelist, for membership tests only."""
    ordered = parse_allowed_sites_ordered(env_value)
    return set(ordered) if ordered is not None else None


def choose_default_site(explicit: Optional[str], whitelist: Optional[List[str]]) -> str:
    """Pick the site used when a tool is called without one.

    Deterministic by construction: an explicit UNIFI_DEFAULT_SITE wins; then
    the literal site "default" if the whitelist contains it; then the first
    whitelist entry as written in the environment; finally "default".
    """
    if explicit and explicit.strip():
        return explicit.strip()
    if whitelist:
        if "default" in whitelist:
            return "default"
        return whitelist[0]
    return "default"


RAW_ALLOWED_SITES = os.getenv("UNIFI_ALLOWED_SITES", "")
ALLOWED_SITES_ORDERED = parse_allowed_sites_ordered(RAW_ALLOWED_SITES)
ALLOWED_SITES = set(ALLOWED_SITES_ORDERED) if ALLOWED_SITES_ORDERED is not None else None

# Default site when no site parameter is provided
DEFAULT_SITE = choose_default_site(os.getenv("UNIFI_DEFAULT_SITE"), ALLOWED_SITES_ORDERED)


# Simple config error for startup validation
class ConfigError(Exception):
    pass


async def validate_site_configuration(list_sites_func: Callable[[], Awaitable[List[Dict[str, Any]]]]) -> None:
    """
    Validate whitelist configuration against controller sites at startup.

    Args:
        list_sites_func: Coroutine returning list of sites (dicts with _id/name/desc)
    """
    if ALLOWED_SITES is None:
        logger.info("✅ Site configuration: ALL-SITES mode (no whitelist)")
        return

    logger.info("Validating site whitelist against controller...")
    sites = await list_sites_func()
    site_keys = {
        (s.get("_id") or "").lower()
        for s in sites
        if isinstance(s, dict)
    } | {
        (s.get("name") or "").lower()
        for s in sites
        if isinstance(s, dict)
    } | {
        (s.get("desc") or "").lower()
        for s in sites
        if isinstance(s, dict)
    }

    missing = [s for s in ALLOWED_SITES if s.lower() not in site_keys]
    if missing:
        available = [s.get("name") or s.get("desc") or s.get("_id") for s in sites if isinstance(s, dict)]
        raise ConfigError(
            f"Site whitelist entries not found: {', '.join(missing)}. "
            f"Available sites: {', '.join([a for a in available if a])}"
        )

    logger.info(f"✅ Site whitelist validated: {len(ALLOWED_SITES)} entries")


# ---------------------------------------------------------------------------
# Domain config dataclasses  -------------------------------------------------
# ---------------------------------------------------------------------------


def parse_bool(value: Any, name: str) -> bool:
    """Read an on/off setting, refusing anything that is neither.

    `UNIFI_VERIFY_SSL=on` used to be read as False, which turned certificate
    checking off without a word.
    """
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"{name} must be true or false.")


@dataclass(slots=True)
class UniFiSettings:
    host: str
    username: str
    password: str
    port: int = 443
    site: str = "default"
    verify_ssl: bool = False
    controller_type: str = "auto"

    @classmethod
    def from_omegaconf(cls, cfg: Any) -> "UniFiSettings":
        """Create from an OmegaConf config object."""
        return cls(
            host=str(cfg.host),
            username=str(cfg.username),
            password=str(cfg.password),
            port=int(cfg.get("port", 443)),
            site=str(cfg.get("site", "default")),
            verify_ssl=parse_bool(cfg.get("verify_ssl", False), "verify_ssl"),
            controller_type=str(cfg.get("controller_type", "auto")),
        )


# ---------------------------------------------------------------------------
# Config loading  -----------------------------------------------------------
# ---------------------------------------------------------------------------


def load_config(path_override: str | Path | None = None) -> OmegaConf:
    """Load YAML config with environment variable substitution.

    Order of precedence:
    1. Environment variable `CONFIG_PATH`
    2. Path provided via `path_override` argument
    3. Relative path `config/config.yaml` in current working directory
    4. Default `config.yaml` bundled within the package (`src/config/`)
    """
    config_path_str: str | None = os.getenv("CONFIG_PATH")
    if path_override:
        config_path_str = str(path_override)

    resolved_path: Path | None = None

    if config_path_str:
        # 1. Check env var / explicit override
        path = Path(config_path_str).expanduser()
        if path.exists() and path.is_file():
            resolved_path = path
            logger.info("Using configuration file from CONFIG_PATH/override: %s", path)
        else:
            logger.error(
                "Configuration file specified by CONFIG_PATH/override not found: %s",
                path,
            )
            raise SystemExit(2)  # Exit if specified path is invalid
    else:
        # 2. Check relative path in CWD
        relative_path = Path("config/config.yaml")
        if relative_path.exists() and relative_path.is_file():
            resolved_path = relative_path
            logger.info("Using configuration file from relative path: %s", relative_path)
        else:
            # 3. Use bundled default config
            try:
                # Use importlib.resources to safely access package data
                config_file_ref = importlib.resources.files("src.config").joinpath("config.yaml")
                if config_file_ref.is_file():
                    resolved_path = Path(str(config_file_ref))  # Convert Traversable to Path
                    logger.info("Using bundled default configuration: %s", resolved_path)
                else:
                    logger.error("Bundled default configuration file could not be accessed (not a file).")
                    raise SystemExit(3)  # Exit if bundled config isn't a file
            except (ModuleNotFoundError, FileNotFoundError, Exception) as e:
                logger.error("Could not find or access bundled default configuration: %s", e)
                raise SystemExit(3)  # Exit if bundled config cannot be loaded

    if resolved_path is None:
        # Should not be reachable if logic above is correct, but safeguard
        logger.critical("Failed to determine configuration file path.")
        raise SystemExit(4)

    cfg = OmegaConf.load(str(resolved_path))

    # Merge env vars for UniFi settings so they override YAML
    unifi_env_overrides: dict[str, Any] = {}
    for key in (
        "host",
        "username",
        "password",
        "port",
        "site",
        "verify_ssl",
        "controller_type",
    ):
        env_key = f"UNIFI_{key.upper()}"
        if (val := os.getenv(env_key)) is not None:
            if key == "verify_ssl":
                val = parse_bool(val, env_key)
            elif key == "controller_type":
                val = val.lower()
            unifi_env_overrides[key] = val
    if unifi_env_overrides:
        logger.debug("Applying env overrides to Unifi config: %s", redact_secrets(unifi_env_overrides))
        cfg.unifi = OmegaConf.merge(cfg.unifi, unifi_env_overrides)

    return cfg


# ---------------------------------------------------------------------------
# Controller Type Configuration
# ---------------------------------------------------------------------------

# Controller type determines API path structure
# Valid values: "auto" (detect), "proxy" (UniFi OS), "direct" (standard)
VALID_CONTROLLER_TYPES = {"auto", "proxy", "direct"}
UNIFI_CONTROLLER_TYPE = os.getenv("UNIFI_CONTROLLER_TYPE", "auto").lower()

# Validate controller type
if UNIFI_CONTROLLER_TYPE not in VALID_CONTROLLER_TYPES:
    logger.warning(
        f"Invalid UNIFI_CONTROLLER_TYPE: '{UNIFI_CONTROLLER_TYPE}'. "
        f"Must be one of: {', '.join(sorted(VALID_CONTROLLER_TYPES))}. "
        f"Defaulting to 'auto'."
    )
    UNIFI_CONTROLLER_TYPE = "auto"

# Tool registration mode (for LLM context optimization)
# Valid values: "eager" (all tools immediately), "lazy" (on-demand loading), "meta_only" (just meta-tools)
# DEFAULT: "lazy" (New in v0.2.0) - Provides 96% token savings with seamless UX
VALID_REGISTRATION_MODES = {"lazy", "eager", "meta_only"}
UNIFI_TOOL_REGISTRATION_MODE = os.getenv("UNIFI_TOOL_REGISTRATION_MODE", "eager").strip().lower()

# Validate registration mode
if UNIFI_TOOL_REGISTRATION_MODE not in VALID_REGISTRATION_MODES:
    logger.warning(
        "Invalid UNIFI_TOOL_REGISTRATION_MODE: '%s'. Must be one of: %s. Using 'eager'.",
        UNIFI_TOOL_REGISTRATION_MODE,
        ", ".join(sorted(VALID_REGISTRATION_MODES)),
    )
    UNIFI_TOOL_REGISTRATION_MODE = "eager"
