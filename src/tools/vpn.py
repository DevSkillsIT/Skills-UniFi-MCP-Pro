"""
Unifi Network MCP VPN tools.

This module provides MCP tools to interact with a Unifi Network Controller's VPN functions,
including managing VPN configurations, site-to-site VPNs, and client VPNs.
Supports multi-site operations with optional site parameter.
"""

import logging
from typing import Any, Dict, Optional, Tuple

from src.exceptions import (
    InvalidSiteParameterError,
    SiteForbiddenError,
    SiteNotFoundError,
)
from src.runtime import config, server, system_manager, vpn_manager
from src.utils.confirmation import create_preview, preview_response, should_auto_confirm, update_preview
from src.utils.permissions import parse_permission
from src.utils.secrets import redact_secrets
from src.utils.site_context import inject_site_metadata, resolve_site_context
from src.validator_registry import UniFiValidatorRegistry

logger = logging.getLogger(__name__)


def _validate_optional(
    resource_type: str, data: Dict[str, Any]
) -> Tuple[bool, Optional[str], Dict[str, Any]]:
    """Validate `data` only when a schema is registered for `resource_type`.

    UniFiValidatorRegistry carries no entry for the VPN resource types, and an
    unregistered type answers "no validator found" -- a message that reads as
    invalid input and rejects every create and update whatever the caller sends.
    A missing schema is a gap in the registry, not a verdict on the request.
    """
    if UniFiValidatorRegistry.get_validator(resource_type) is None:
        logger.warning(f"No validator registered for '{resource_type}'; forwarding the request unvalidated.")
        return True, None, data
    is_valid, error_msg, validated = UniFiValidatorRegistry.validate(resource_type, data)
    return is_valid, error_msg, validated or {}


@server.tool(
    name="unifi_list_vpn_configs",
    description="Configurações VPN do controlador UniFi Network — túneis site-to-site, acesso remoto e parâmetros de conectividade segura entre redes, filiais ou dispositivos remotos. Use quando precisar listar VPN configs, auditar túneis ou revisar acesso remoto. Retorna lista completa de VPNs com tipo, protocolo, endpoints e settings no controlador UniFi.",
)
async def list_vpn_configs(site: Optional[str] = None) -> Dict[str, Any]:
    """
    Implementation for listing VPN configurations with multi-site support.

    Args:
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with VPN configurations list and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        configs = await vpn_manager.get_vpn_configs(site=site_slug)

        # Convert VPNConfig objects to plain dictionaries
        configs_raw = [c.raw if hasattr(c, "raw") else c for c in configs]

        return inject_site_metadata(
            {
                "success": True,
                "count": len(configs_raw),
                "vpn_configs": redact_secrets(configs_raw),
            },
            site_id,
            site_name,
            site_slug,
        )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except Exception as e:
        logger.error(f"Error listing VPN configurations: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_get_vpn_config_details",
    description="Detalhes completos de configuração VPN UniFi Network específica — informações de túnel site-to-site, acesso remoto ou parâmetros de conectividade identificados por ID único. Use quando precisar auditar VPN específica, validar túnel ou revisar endpoints. Retorna tipo, protocolo e settings da VPN config no controlador UniFi. Senhas e chaves saem mascaradas; use reveal_secrets=true só quando o usuário pedir o segredo.",
)
async def get_vpn_config_details(
    config_id: str, site: Optional[str] = None, reveal_secrets: bool = False
) -> Dict[str, Any]:
    """
    Implementation for getting VPN configuration details with multi-site support.

    Args:
        config_id: The _id of the VPN configuration
        site: Optional site name/slug. If None, uses current default site
        reveal_secrets: Return passwords and keys in clear text instead of masked.

    Returns:
        Dict with VPN configuration details and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        config = await vpn_manager.get_vpn_config_details(config_id, site=site_slug)
        if config:
            config_raw = config.raw if hasattr(config, "raw") else config
            return inject_site_metadata(
                {
                    "success": True,
                    "vpn_config": config_raw if reveal_secrets else redact_secrets(config_raw),
                },
                site_id,
                site_name,
                site_slug,
            )
        else:
            return inject_site_metadata(
                {
                    "success": False,
                    "error": f"VPN configuration with ID {config_id} not found",
                },
                site_id,
                site_name,
                site_slug,
            )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except Exception as e:
        logger.error(f"Error getting VPN configuration details: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_create_vpn_config",
    description="Criação de configuração VPN UniFi Network com validação — novo túnel site-to-site, acesso remoto ou conectividade segura com confirmação obrigatória. Use quando precisar adicionar VPN, configurar túnel ou habilitar acesso remoto. Cria VPN config validada no controlador UniFi com suporte multi-site.",
    permission_category="vpn",
    permission_action="create",
)
async def create_vpn_config(
    config_data: Dict[str, Any], confirm: bool = False, site: Optional[str] = None
) -> Dict[str, Any]:
    """
    Implementation for creating VPN configuration with multi-site support.

    Args:
        config_data: VPN configuration data
        confirm: Must be set to True to execute
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with operation result and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    if not parse_permission(config.permissions, "vpn", "create"):
        logger.warning("Permission denied for creating VPN configuration.")
        return {"success": False, "error": "Permission denied to create VPN configuration."}

    if not config_data:
        return {"success": False, "error": "config_data is required"}

    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        # Validate the configuration data
        is_valid, error_msg, validated_data = _validate_optional("vpn_config_create", config_data)
        if not is_valid:
            logger.warning(f"Invalid VPN configuration create data: {error_msg}")
            return {"success": False, "error": f"Invalid VPN configuration data: {error_msg}"}

        if not confirm and not should_auto_confirm():
            return create_preview(
                resource_type="vpn_config",
                resource_name=validated_data.get("name", "Unknown"),
                resource_data=validated_data,
            )

        # Create the VPN configuration
        result = await vpn_manager.create_vpn_config(validated_data, site=site_slug)
        if result:
            return inject_site_metadata(
                {
                    "success": True,
                    "config_id": result.get("_id"),
                    "details": redact_secrets(result),
                },
                site_id,
                site_name,
                site_slug,
            )
        else:
            return inject_site_metadata(
                {
                    "success": False,
                    "error": "Failed to create VPN configuration",
                },
                site_id,
                site_name,
                site_slug,
            )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except Exception as e:
        logger.error(f"Error creating VPN configuration: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_update_vpn_config",
    description="Configurações VPN do UniFi Network — altera túnel site-to-site, acesso remoto, endpoints e parâmetros de uma VPN por ID, e também liga ou desliga o túnel pelo parâmetro enabled, sem removê-lo. Use quando precisar ajustar, habilitar ou desabilitar uma VPN. Exige confirmação e retorna os campos alterados lidos do controlador UniFi, com suporte multi-site.",
    permission_category="vpn",
    permission_action="update",
)
async def update_vpn_config(
    config_id: str,
    update_data: Optional[Dict[str, Any]] = None,
    confirm: bool = False,
    site: Optional[str] = None,
    enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Implementation for updating VPN configuration with multi-site support.

    Args:
        config_id: The unique identifier (_id) of the VPN configuration to update
        update_data: Dictionary of fields to update. Optional when only `enabled` changes
        confirm: Must be set to True to execute
        site: Optional site name/slug. If None, uses current default site
        enabled: Target on/off state of the tunnel. The controller keeps this as an
            ordinary field of the networkconf record, so the state travels in the
            same body as every other field rather than through its own endpoint

    Returns:
        Dict with operation result and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    if not parse_permission(config.permissions, "vpn", "update"):
        logger.warning(f"Permission denied for updating VPN configuration ({config_id}).")
        return {"success": False, "error": "Permission denied to update VPN configuration."}

    if not config_id:
        return {"success": False, "error": "config_id is required"}

    # A named argument states the intent more precisely than a key buried in the
    # free-form payload, so it outranks an "enabled" carried inside update_data.
    changes: Dict[str, Any] = dict(update_data or {})
    if enabled is not None:
        changes["enabled"] = enabled

    if not changes:
        return {
            "success": False,
            "error": "nothing to change: supply update_data fields, enabled, or both",
        }

    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        # Validate everything that will be sent, the enabled flag included
        is_valid, error_msg, validated_data = _validate_optional("vpn_config_update", changes)
        if not is_valid:
            logger.warning(f"Invalid VPN configuration update data for ID {config_id}: {error_msg}")
            return {"success": False, "error": f"Invalid update data: {error_msg}"}

        # Fetch current state for preview
        current = await vpn_manager.get_vpn_config_details(config_id, site=site_slug)
        if not current:
            return {"success": False, "error": "VPN configuration not found"}

        if not confirm and not should_auto_confirm():
            return update_preview(
                resource_type="vpn_config",
                resource_id=config_id,
                resource_name=current.get("name"),
                current_state=current,
                updates=validated_data,
            )

        # Perform the update
        success = await vpn_manager.update_vpn_config(config_id, validated_data, site=site_slug)
        if success:
            # Fetch updated details
            updated = await vpn_manager.get_vpn_config_details(config_id, site=site_slug)
            return inject_site_metadata(
                {
                    "success": True,
                    "config_id": config_id,
                    "updated_fields": list(validated_data.keys()),
                    "details": redact_secrets(updated),
                },
                site_id,
                site_name,
                site_slug,
            )
        else:
            return inject_site_metadata(
                {
                    "success": False,
                    "error": f"Failed to update VPN configuration {config_id}",
                },
                site_id,
                site_name,
                site_slug,
            )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except Exception as e:
        logger.error(f"Error updating VPN configuration {config_id}: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


@server.tool(
    name="unifi_delete_vpn_config",
    description="Exclusão de configuração VPN UniFi Network via ID — remoção permanente de túnel site-to-site, acesso remoto ou conectividade segura com confirmação obrigatória. Use quando precisar remover VPN obsoleta ou limpar túneis. Executa delete permanente de VPN config no controlador UniFi com suporte multi-site.",
    permission_category="vpn",
    permission_action="delete",
)
async def delete_vpn_config(config_id: str, confirm: bool = False, site: Optional[str] = None) -> Dict[str, Any]:
    """
    Implementation for deleting VPN configuration with multi-site support.

    Args:
        config_id: The unique identifier (_id) of the VPN configuration to delete
        confirm: Must be set to True to execute
        site: Optional site name/slug. If None, uses current default site

    Returns:
        Dict with operation result and site metadata

    Raises:
        SiteNotFoundError: Site not found in controller
        SiteForbiddenError: Access to site denied by whitelist
        InvalidSiteParameterError: Site parameter validation failed
    """
    if not parse_permission(config.permissions, "vpn", "delete"):
        logger.warning(f"Permission denied for deleting VPN configuration ({config_id}).")
        return {"success": False, "error": "Permission denied to delete VPN configuration."}

    if not config_id:
        return {"success": False, "error": "config_id is required"}

    try:
        # Resolve site context and get metadata
        site_id, site_name, site_slug = await resolve_site_context(site, system_manager)

        # Fetch current state for preview
        current = await vpn_manager.get_vpn_config_details(config_id, site=site_slug)
        if not current:
            return {"success": False, "error": "VPN configuration not found"}

        if not confirm and not should_auto_confirm("delete"):
            return preview_response(
                action="delete",
                resource_type="vpn_config",
                resource_id=config_id,
                resource_name=current.get("name"),
                current_state=current,
                proposed_changes={"deleted": True},
                warnings=["This will permanently delete the VPN configuration"],
            )

        # Delete the VPN configuration
        success = await vpn_manager.delete_vpn_config(config_id, site=site_slug)
        if success:
            return inject_site_metadata(
                {
                    "success": True,
                    "message": f"VPN configuration {config_id} deleted successfully",
                },
                site_id,
                site_name,
                site_slug,
            )
        else:
            return inject_site_metadata(
                {
                    "success": False,
                    "error": f"Failed to delete VPN configuration {config_id}",
                },
                site_id,
                site_name,
                site_slug,
            )
    except (SiteNotFoundError, SiteForbiddenError, InvalidSiteParameterError) as e:
        logger.warning(f"Site parameter validation error: {e.message}")
        raise
    except Exception as e:
        logger.error(f"Error deleting VPN configuration {config_id}: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
