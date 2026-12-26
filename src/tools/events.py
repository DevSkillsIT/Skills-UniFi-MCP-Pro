"""
Unifi Network MCP event and alarm tools.

This module provides MCP tools to read the controller's event log. Archiving
alarms lives in `alarm_archive`, because current controllers do not serve it.
"""

import logging
from typing import Any, Dict, List, Optional

from src.exceptions import (
    InvalidSiteParameterError,
    SiteForbiddenError,
    SiteNotFoundError,
)
from src.managers.event_manager import EVENT_TYPE_HOURS, LOG_CATEGORIES, LOG_SEVERITIES, EndpointNotServedError
from src.runtime import event_manager, server, system_manager
from src.utils.site_context import inject_site_metadata, resolve_site_context

logger = logging.getLogger(__name__)


@server.tool(
    name="unifi_list_events",
    description="Eventos do controlador UniFi Network — quedas e reconexões de clientes e equipamentos, troca de canal, falhas de porta, PoE e atualizações, do mais recente para o mais antigo. Use quando precisar investigar por que algo caiu, quem reconecta toda hora ou o que mudou no site. Para achar um cliente, AP ou SSID use search com o nome ou o MAC; para ver só a infraestrutura use categories=['UNIFI_DEVICES','UNIFI_ETHERNET_PORTS','POWER']. Retorna horário, tipo, severidade, mensagem, cliente e equipamento; total diz quantos existem na janela.",
)
async def list_events(
    within_hours: int = 24,
    limit: int = 50,
    start: int = 0,
    event_type: Optional[str] = None,
    categories: Optional[List[str]] = None,
    severities: Optional[List[str]] = None,
    search: Optional[str] = None,
    site: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Implementation for listing events with multi-site support.

    Args:
        within_hours: How many hours back to look (default: 24)
        limit: Maximum number of events to return (default: 50, capped at 3000)
        start: Offset for pagination (default: 0)
        event_type: Exact event type, e.g. 'DEVICE_UNREACHABLE' (see unifi_get_event_types)
        categories: CLIENT_DEVICES, UNIFI_DEVICES, UNIFI_ETHERNET_PORTS, POWER, SECURITY,
            INTERNET_AND_WAN, SOFTWARE_UPDATES, VPN or AUDIT. Default: all but AUDIT
        severities: LOW, MEDIUM, HIGH or VERY_HIGH. Default: all
        search: Text in the event: a client, device or SSID name, or a MAC
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with events list and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        read = await event_manager.read_events(
            within=within_hours,
            limit=limit,
            start=start,
            event_type=event_type,
            categories=categories,
            severities=severities,
            search=search,
            site=site_slug,
        )

        return inject_site_metadata(
            {
                "success": True,
                "count": len(read["rows"]),
                "total": read["total"],
                "within_hours": within_hours,
                "start": start,
                "events": read["rows"],
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except EndpointNotServedError as e:
        logger.warning(f"Event log unavailable on this controller: {e.message}")
        return inject_site_metadata(e.to_dict(), site_id, site_name, site_slug)
    except Exception as e:
        logger.error(f"Error listing events: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_list_alarms",
    description="Alarmes do controlador UniFi Network — ocorrências de severidade alta e muito alta do site, como equipamento fora do ar e falha de segurança, nos últimos 30 dias. Use quando precisar saber o que é grave antes de olhar o histórico completo em unifi_list_events. Retorna horário, severidade, mensagem e equipamento; include_archived só tem efeito em controladores antigos, porque o log atual não guarda estado de arquivado.",
)
async def list_alarms(
    include_archived: bool = False,
    limit: int = 50,
    within_hours: int = 720,
    site: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Implementation for listing alarms with multi-site support.

    Args:
        include_archived: Include alarms already archived; older controllers only (default: False)
        limit: Maximum number of alarms to return (default: 50)
        within_hours: How many hours back to look (default: 720, 30 days)
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with alarms list and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        read = await event_manager.read_alarms(
            within=within_hours, limit=limit, archived=include_archived, site=site_slug
        )

        return inject_site_metadata(
            {
                "success": True,
                "count": len(read["rows"]),
                "total": read["total"],
                "within_hours": within_hours,
                "alarms": read["rows"],
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except EndpointNotServedError as e:
        logger.warning(f"Alarm list unavailable on this controller: {e.message}")
        return inject_site_metadata(e.to_dict(), site_id, site_name, site_slug)
    except Exception as e:
        logger.error(f"Error listing alarms: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_event_types",
    description="Tipos de evento registrados no site UniFi Network nos últimos 7 dias — nome exato, categoria, severidade e quantidade de cada um, do mais frequente para o menos. Use antes de filtrar o log com event_type em unifi_list_events, ou para ter um panorama do que mais acontece no site. Conta os 1000 eventos mais recentes; se events_total for maior, um tipo raro pode ficar de fora. Retorna também as categorias e severidades aceitas como filtro.",
)
async def get_event_types(site: Optional[str] = None) -> Dict[str, Any]:
    """
    Implementation for listing the event types a site logs.

    Args:
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with the event types seen, how often, and the filters available
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        seen = await event_manager.event_types(site=site_slug)
        return inject_site_metadata(
            {
                "success": True,
                "count": len(seen["types"]),
                "within_hours": EVENT_TYPE_HOURS,
                "events_read": seen["read"],
                "events_total": seen["total"],
                "event_types": seen["types"],
                "categories": LOG_CATEGORIES,
                "severities": list(LOG_SEVERITIES),
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except EndpointNotServedError as e:
        logger.warning(f"Event log unavailable on this controller: {e.message}")
        return inject_site_metadata(e.to_dict(), site_id, site_name, site_slug)
    except Exception as e:
        logger.error(f"Error getting event types: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
