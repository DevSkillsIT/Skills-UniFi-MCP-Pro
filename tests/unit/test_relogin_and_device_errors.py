"""Relogin real e erro visível na listagem de equipamentos.

Medido em 05/11/2026: depois que a sessão do controlador venceu, `unifi_list_devices`
respondia `success: true, devices: []` em todos os sites. Dois defeitos somados:

1. no `LoginRequired`, `initialize()` voltava na hora (já "inicializado", com a sessão
   aberta), então o relogin não acontecia e a nova tentativa usava o cookie vencido;
2. `get_devices` engolia o 401 e devolvia `[]`, que a ferramenta apresentava como sucesso.
"""

from unittest.mock import AsyncMock, MagicMock

import pytest
from aiounifi.errors import LoginRequired
from aiounifi.models.api import ApiRequest

from src.managers import connection_manager as modulo_da_conexao
from src.managers.connection_manager import ConnectionManager
from src.managers.device_manager import DeviceManager


def _sessao_aberta() -> MagicMock:
    sessao = MagicMock()
    sessao.closed = False
    sessao.close = AsyncMock()
    return sessao


@pytest.mark.asyncio
async def test_login_required_forces_a_real_relogin_and_retries_on_the_new_controller(monkeypatch):
    conexao = ConnectionManager(
        host="unifi.exemplo.invalid", username="leitura", password="x", port=8443, max_retries=1, retry_delay=0
    )
    controlador_vencido = MagicMock()
    controlador_vencido.request = AsyncMock(side_effect=LoginRequired("sessão vencida"))
    conexao.controller = controlador_vencido
    conexao._aiohttp_session = _sessao_aberta()
    conexao._initialized = True
    conexao._unifi_os_override = False

    controlador_novo = MagicMock()
    controlador_novo.login = AsyncMock()
    controlador_novo.request = AsyncMock(return_value={"meta": {"rc": "ok"}, "data": [{"_id": "d1"}]})
    monkeypatch.setattr(modulo_da_conexao, "Controller", MagicMock(return_value=controlador_novo))
    monkeypatch.setattr(modulo_da_conexao.aiohttp, "ClientSession", MagicMock(return_value=_sessao_aberta()))
    monkeypatch.setattr(modulo_da_conexao.aiohttp, "TCPConnector", MagicMock())
    monkeypatch.setattr(modulo_da_conexao, "detect_with_retry", AsyncMock(return_value=False))
    monkeypatch.setattr(conexao, "_load_site_mappings", AsyncMock())

    resultado = await conexao._request_locked(ApiRequest(method="get", path="/stat/device"))

    assert resultado == [{"_id": "d1"}]
    controlador_novo.login.assert_awaited_once()
    # O controlador da sessão vencida não recebe a nova tentativa.
    controlador_vencido.request.assert_awaited_once()
    assert conexao.controller is controlador_novo


@pytest.mark.asyncio
async def test_failed_relogin_raises_instead_of_retrying_the_expired_session(monkeypatch):
    conexao = ConnectionManager(
        host="unifi.exemplo.invalid", username="leitura", password="x", port=8443, max_retries=1, retry_delay=0
    )
    controlador_vencido = MagicMock()
    controlador_vencido.request = AsyncMock(side_effect=LoginRequired("sessão vencida"))
    conexao.controller = controlador_vencido
    conexao._aiohttp_session = _sessao_aberta()
    conexao._initialized = True
    conexao._unifi_os_override = False

    controlador_recusado = MagicMock()
    controlador_recusado.login = AsyncMock(side_effect=LoginRequired("credencial recusada"))
    monkeypatch.setattr(modulo_da_conexao, "Controller", MagicMock(return_value=controlador_recusado))
    monkeypatch.setattr(modulo_da_conexao.aiohttp, "ClientSession", MagicMock(return_value=_sessao_aberta()))
    monkeypatch.setattr(modulo_da_conexao.aiohttp, "TCPConnector", MagicMock())
    monkeypatch.setattr(modulo_da_conexao, "detect_with_retry", AsyncMock(return_value=False))

    with pytest.raises(ConnectionError):
        await conexao._request_locked(ApiRequest(method="get", path="/stat/device"))
    controlador_vencido.request.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_devices_propagates_the_controller_error_instead_of_an_empty_list():
    conexao = MagicMock()
    conexao.site = "default"
    conexao.get_cached = MagicMock(return_value=None)
    conexao.request = AsyncMock(side_effect=ConnectionError("401 Unauthorized"))
    gerente = DeviceManager(conexao)

    with pytest.raises(ConnectionError):
        await gerente.get_devices(site="acme")
    conexao._update_cache.assert_not_called()


@pytest.mark.asyncio
async def test_list_devices_tool_reports_failure_when_the_controller_refuses(monkeypatch):
    from src.tools import devices as ferramentas_de_equipamentos

    monkeypatch.setattr(
        ferramentas_de_equipamentos,
        "resolve_site_context",
        AsyncMock(return_value=("id-acme", "Acme", "acme")),
    )
    monkeypatch.setattr(
        ferramentas_de_equipamentos.device_manager,
        "get_devices",
        AsyncMock(side_effect=ConnectionError("401 Unauthorized")),
    )

    resposta = await ferramentas_de_equipamentos.list_devices(site="acme")

    assert resposta["success"] is False
    assert resposta["devices"] == []
