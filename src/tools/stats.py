"""Unifi Network MCP statistics tools.

Every tool here is site-scoped: the `site` parameter is resolved, validated
against the whitelist, reported back in the response metadata, and carried into
the controller call.
"""

import logging
from typing import Any, Dict, Optional

from src.exceptions import (
    InvalidSiteParameterError,
    SiteForbiddenError,
    SiteNotFoundError,
)
from src.runtime import server, stats_manager, system_manager
from src.utils.site_context import inject_site_metadata, resolve_site_context

logger = logging.getLogger(__name__)


@server.tool(
    name="unifi_get_system_stats",
    description="Métricas de recursos e capacidade do site UniFi Network — CPU e memória médias e máximas dos equipamentos adotados, contagem de dispositivos por estado, throughput instantâneo e clientes conectados. Use quando precisar monitorar performance, auditar recursos ou analisar capacidade do site. Retorna versão do controlador, saúde por subsistema e métricas agregadas no controlador UniFi.",
)
async def get_system_stats(site: Optional[str] = None) -> Dict[str, Any]:
    """Resource and capacity metrics for the site.

    Args:
        site: Site slug or display name. Defaults to the configured site.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        stats = await stats_manager.get_system_stats(site=site_slug)
        return inject_site_metadata(
            {"success": True, "system_stats": stats},
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error getting system statistics: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_device_stats",
    description="Estatísticas de um equipamento UniFi Network específico — aceita endereço MAC, _id do controlador ou nome do dispositivo como identificador. Use quando precisar monitorar device específico, analisar performance ou diagnosticar problemas. Retorna snapshot atual com CPU, memória, uptime, clientes e portas, mais série horária de tráfego quando o equipamento é um access point no controlador UniFi.",
)
async def get_device_stats(
    device_id: str, duration_hours: int = 24, site: Optional[str] = None
) -> Dict[str, Any]:
    """Statistics for one device.

    Args:
        device_id: MAC address, controller `_id`, or device name. The response
            reports which form matched under `matched_by`.
        duration_hours: Length of the traffic series window.
        site: Site slug or display name.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        stats = await stats_manager.get_device_stats(device_id, duration_hours=duration_hours, site=site_slug)
        if not stats:
            return inject_site_metadata(
                {
                    "success": False,
                    "error": (
                        f"No device matched '{device_id}' on this site. "
                        "Accepted identifiers: MAC address, controller _id, or device name."
                    ),
                },
                site_id,
                site_name,
                site_slug,
            )
        return inject_site_metadata(
            {"success": True, "device_stats": stats},
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error getting device statistics: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_network_stats",
    description="Estatísticas por rede do site UniFi Network — quebra real por VLAN e segmento com contagem de clientes com fio, sem fio e visitantes, além de tráfego acumulado por rede. Use quando precisar comparar consumo entre VLANs, auditar distribuição de clientes ou dimensionar segmentos. Retorna uma linha por rede configurada mais um balde explícito para clientes que o controlador não atribuiu a nenhuma rede.",
)
async def get_network_stats(site: Optional[str] = None, include_site_series: bool = False) -> Dict[str, Any]:
    """Per-network breakdown for the site.

    Args:
        site: Site slug or display name.
        include_site_series: Also return the hourly site-wide series. Kept
            separate because it is not a per-network figure and inflates the
            response.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        networks = await stats_manager.get_network_stats(site=site_slug)

        result: Dict[str, Any] = {
            "success": True,
            "count": len(networks),
            "network_stats": networks,
            "traffic_basis": "Per-network byte counters are cumulative since each client associated.",
        }
        if include_site_series:
            result["site_series"] = await stats_manager.get_site_series(site=site_slug)
            result["site_series_attrs"] = (
                "Only wlan_bytes, num_sta, lan-num_sta and wlan-num_sta are served at site level; "
                "the controller drops rx_bytes/tx_bytes from this report."
            )
        return inject_site_metadata(result, site_id, site_name, site_slug)
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error getting network statistics: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_client_stats",
    description="Série horária de tráfego de um cliente específico no controlador UniFi Network — consumo de download e upload por hora identificado pelo endereço MAC. Use quando precisar investigar consumo de um dispositivo, montar histórico de uso ou identificar picos. Retorna uma linha por hora da janela solicitada no controlador UniFi.",
)
async def get_client_stats(
    client_mac: str, duration_hours: int = 24, site: Optional[str] = None
) -> Dict[str, Any]:
    """Hourly traffic series for one client.

    Args:
        client_mac: MAC address of the client. Required -- the controller's
            report endpoint has no "all clients" mode.
        duration_hours: Length of the window.
        site: Site slug or display name.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        rows = await stats_manager.get_client_stats(client_mac, duration_hours=duration_hours, site=site_slug)
        return inject_site_metadata(
            {
                "success": True,
                "client_mac": client_mac,
                "count": len(rows),
                "client_stats": rows,
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error getting client statistics: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_ap_stats",
    description="Estatísticas completas dos access points do site UniFi Network — por AP: CPU, memória, uptime e tráfego; por rádio: canal em uso e canal configurado, largura em uso e configurada, potência e seus limites, ocupação do ar separada entre o próprio AP e terceiros, retransmissões, satisfação, streams espaciais e suporte a DFS e 160MHz; por SSID: BSSID, clientes, sinal médio e erros. Use quando precisar escolher canal, diagnosticar interferência, dimensionar cobertura ou justificar uma mudança de RF. Com include_channel_survey=true acrescenta, por banda, quantos vizinhos ocupam cada canal permitido e qual o mais forte no controlador UniFi.",
)
async def get_ap_stats(
    duration_hours: int = 24,
    site: Optional[str] = None,
    include_channel_survey: bool = False,
    survey_min_signal_dbm: int = -80,
) -> Dict[str, Any]:
    """Per-access-point statistics, radios and broadcast SSIDs.

    Args:
        duration_hours: Window for the traffic series, and for how far back a
            neighbour scan row still counts.
        site: Site slug or display name.
        include_channel_survey: Also return, per band, which channels carry a
            neighbour loud enough to take airtime. Off by default because it
            queries the neighbour scan, which on a busy site is hundreds of rows.
        survey_min_signal_dbm: Floor for a neighbour to count as competing.
            Defaults to -80 dBm. A count that includes every distant beacon
            argues for moving off a channel that is in fact empty: one site
            heard 142 networks on 5GHz channel 161, none above -80 dBm, while
            the radio measured 1% airtime used by others.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        aps = await stats_manager.get_ap_stats(duration_hours=duration_hours, site=site_slug)
        result: Dict[str, Any] = {"success": True, "count": len(aps), "ap_stats": aps}
        if include_channel_survey:
            try:
                result["channel_survey"] = await stats_manager.get_channel_survey(
                    duration_hours=duration_hours, site=site_slug, min_signal_dbm=survey_min_signal_dbm
                )
            except Exception as e:
                # The access points' own numbers still stand; the missing half is named.
                result["channel_survey"], result["channel_survey_error"] = None, str(e)
        return inject_site_metadata(result, site_id, site_name, site_slug)
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error getting AP statistics: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_switch_stats",
    description="Estatísticas dos switches do site UniFi Network — por switch, com CPU, memória, uptime, total de portas, portas ativas, portas com PoE e contadores de tráfego por porta. Use quando precisar monitorar switches, analisar tráfego de portas ou diagnosticar conectividade. Retorna snapshot ao vivo, pois o controlador não serve relatório horário para switches.",
)
async def get_switch_stats(site: Optional[str] = None) -> Dict[str, Any]:
    """Per-switch statistics.

    Args:
        site: Site slug or display name.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        switches = await stats_manager.get_switch_stats(site=site_slug)
        return inject_site_metadata(
            {
                "success": True,
                "count": len(switches),
                "switch_stats": switches,
                "series_availability": "Live snapshot only; the controller serves an hourly report for access points, not switches.",
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error getting switch statistics: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_list_client_sessions",
    description="Histórico de conexões de clientes no UniFi Network — quando cada cliente entrou, quanto tempo ficou, em qual access point, quantas vezes trocou de AP, satisfação e tráfego, da mais recente para a mais antiga. Use quando precisar saber se um aparelho fica caindo, por onde ele andou ou quem estava conectado num período. Informe client_mac para um cliente só; sem ele, lista as conexões do site. Para o motivo de cada queda, use unifi_list_events com search.",
)
async def list_client_sessions(
    client_mac: Optional[str] = None, duration_hours: int = 24, limit: int = 50, site: Optional[str] = None
) -> Dict[str, Any]:
    """Connections clients made to the network.

    Args:
        client_mac: Only this client. Every client of the site when omitted.
        duration_hours: How far back to look.
        limit: Sessions to return, up to 500.
        site: Site slug or display name.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        limit = min(max(1, limit), 500)
        sessions = await stats_manager.get_client_sessions(
            client_mac=client_mac, duration_hours=duration_hours, limit=limit, site=site_slug
        )
        return inject_site_metadata(
            {
                "success": True,
                "count": len(sessions),
                "may_have_more": len(sessions) == limit,
                "duration_hours": duration_hours,
                "sessions": sessions,
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error listing client sessions: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_list_wifi_anomalies",
    description="Problemas de Wi-Fi que o próprio controlador UniFi Network detectou — latência alta, falha de DNS, sinal fraco, excesso de retransmissão, canal saturado e outros, por cliente ou access point, com quantas vezes ocorreu e quando foi a última. Use quando reclamarem de Wi-Fi lento ou instável e for preciso saber quem é afetado e por quê. Retorna do mais recorrente para o menos.",
)
async def list_wifi_anomalies(duration_hours: int = 24, site: Optional[str] = None) -> Dict[str, Any]:
    """Wi-Fi problems detected by the controller.

    Args:
        duration_hours: How far back to look.
        site: Site slug or display name.
    """
    try:
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)
        anomalies = await stats_manager.get_wifi_anomalies(duration_hours=duration_hours, site=site_slug)
        return inject_site_metadata(
            {"success": True, "count": len(anomalies), "duration_hours": duration_hours, "anomalies": anomalies},
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError):
        raise
    except Exception as e:
        logger.error(f"Error listing Wi-Fi anomalies: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
