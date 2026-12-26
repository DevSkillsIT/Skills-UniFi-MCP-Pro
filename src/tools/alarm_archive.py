"""
Unifi Network MCP alarm archiving tools.

A category of its own so it can stay off: UniFi Network 10.5.67 answers 404 for
`/cmd/evtmgr`, and its log has no archived state. Enable `alarm_archive` in
UNIFI_ENABLED_CATEGORIES only for an older controller.
"""

import logging
from typing import Any, Dict, Optional

from src.exceptions import (
    InvalidSiteParameterError,
    SiteForbiddenError,
    SiteNotFoundError,
)
from src.managers.event_manager import EndpointNotServedError
from src.runtime import config, event_manager, server, system_manager
from src.utils.confirmation import preview_response, should_auto_confirm
from src.utils.permissions import parse_permission
from src.utils.site_context import inject_site_metadata, resolve_site_context

logger = logging.getLogger(__name__)


@server.tool(
    name="unifi_archive_alarm",
    description="Arquivamento de alarme específico do UniFi Network via ID — marca a notificação como resolvida e a retira do painel de alarmes ativos, com confirmação obrigatória. Use quando precisar baixar um aviso já tratado ou limpar alarme resolvido. Executa o comando de arquivamento no controlador UniFi e confirma que o próprio controlador aceitou a operação.",
    permission_category="events",
    permission_action="update",
)
async def archive_alarm(alarm_id: str, confirm: bool = False, site: Optional[str] = None) -> Dict[str, Any]:
    """
    Implementation for archiving one alarm with multi-site support.

    Args:
        alarm_id: The _id of the alarm to archive
        confirm: Must be set to True to execute
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with operation result and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    if not parse_permission(config.permissions, "event", "update"):
        logger.warning(f"Permission denied for archiving alarm ({alarm_id}).")
        return {"success": False, "error": "Permission denied to archive alarms."}

    if not alarm_id:
        return {"success": False, "error": "alarm_id is required"}

    if not confirm and not should_auto_confirm():
        # The current state is deliberately left empty: reading the alarm back
        # would cost a second call on a path this controller may not serve.
        return preview_response(
            action="archive",
            resource_type="alarm",
            resource_id=alarm_id,
            current_state={},
            proposed_changes={"archived": True},
            warnings=["The alarm leaves the active panel; the underlying event is not deleted."],
        )

    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        success = await event_manager.archive_alarm(alarm_id, site=site_slug)
        if success:
            return inject_site_metadata(
                {
                    "success": True,
                    "message": f"Alarm {alarm_id} archived successfully",
                },
                site_id,
                site_name,
                site_slug,
            )
        return inject_site_metadata(
            {
                "success": False,
                "error": f"Failed to archive alarm {alarm_id}",
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except EndpointNotServedError as e:
        logger.warning(f"Alarm archiving unavailable on this controller: {e.message}")
        return inject_site_metadata(e.to_dict(), site_id, site_name, site_slug)
    except Exception as e:
        logger.error(f"Error archiving alarm {alarm_id}: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_archive_all_alarms",
    description="Arquivamento em lote de todos os alarmes ativos do UniFi Network — marca cada notificação pendente do site como resolvida, com confirmação obrigatória. Use quando precisar zerar o painel depois de tratar uma ocorrência que gerou muitos avisos. Executa o arquivamento em massa no controlador UniFi e confirma que o próprio controlador aceitou a operação.",
    permission_category="events",
    permission_action="update",
)
async def archive_all_alarms(confirm: bool = False, site: Optional[str] = None) -> Dict[str, Any]:
    """
    Implementation for archiving every active alarm with multi-site support.

    Args:
        confirm: Must be set to True to execute
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with operation result and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    if not parse_permission(config.permissions, "event", "update"):
        logger.warning("Permission denied for archiving all alarms.")
        return {"success": False, "error": "Permission denied to archive alarms."}

    if not confirm and not should_auto_confirm():
        return preview_response(
            action="archive",
            resource_type="alarm",
            resource_id="all-active-alarms",
            current_state={},
            proposed_changes={"archived": True},
            warnings=["Every active alarm on the site leaves the panel at once."],
        )

    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        success = await event_manager.archive_all_alarms(site=site_slug)
        if success:
            return inject_site_metadata(
                {
                    "success": True,
                    "message": "All active alarms archived successfully",
                },
                site_id,
                site_name,
                site_slug,
            )
        return inject_site_metadata(
            {
                "success": False,
                "error": "Failed to archive all alarms",
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except EndpointNotServedError as e:
        logger.warning(f"Alarm archiving unavailable on this controller: {e.message}")
        return inject_site_metadata(e.to_dict(), site_id, site_name, site_slug)
    except Exception as e:
        logger.error(f"Error archiving all alarms: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
