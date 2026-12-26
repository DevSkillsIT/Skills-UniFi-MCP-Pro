import asyncio
import contextlib
import contextvars
import json
import logging
import re
import ssl
import time
import time as _time
from typing import Any, Dict, Optional

import aiohttp
from aiounifi.controller import Controller
from aiounifi.errors import (
    AiounifiException,
    Forbidden,
    LoginRequired,
    RequestError,
    ResponseError,
)
from aiounifi.models.api import ERRORS, ApiRequest, ApiRequestV2
from aiounifi.models.configuration import Configuration

from src.bootstrap import ALLOWED_SITES  # Site whitelist (None = ALL)
from src.exceptions import ControllerRefusedError
from src.utils.request_paths import check_request_path, site_slug
from src.utils.secrets import refuse_masked_values

logger = logging.getLogger("unifi-network-mcp")

# Seconds without a new login after the controller rejects one: doubles on each
# rejection up to the ceiling. Repeating a wrong password locks the account,
# and this one controller serves every site.
LOGIN_BACKOFF_BASE = 60
LOGIN_BACKOFF_MAX = 900

# Write locks held by the running task. Non-empty means a read-modify-write is in
# progress, and its reads must come from the controller.
_WRITES_HELD: contextvars.ContextVar[frozenset] = contextvars.ContextVar("unifi_writes_held", default=frozenset())


def writes_held() -> frozenset:
    return _WRITES_HELD.get()


@contextlib.contextmanager
def write_scope(key: str = "read"):
    """Skip the cache for every read made inside the block, by this task only."""
    token = _WRITES_HELD.set(_WRITES_HELD.get() | {key})
    try:
        yield
    finally:
        _WRITES_HELD.reset(token)


class LoginRejectedError(Exception):
    """The controller answered the login and refused it."""


def _controller_reason(error: Exception) -> Optional[str]:
    """The controller's own `meta.msg` carried by an aiounifi exception.

    On HTTP 400 aiounifi decodes the body and raises with the whole envelope as
    the exception argument, so the reason the controller gave -- for instance
    `api.err.InvalidFixedIP` or `api.err.ApGroupMissing` -- is recoverable. On
    403 it raises with no body at all, and the reason is known from the status.

    Returns None for anything else, notably the 404 that `ResponseError`
    reports, so "this controller does not serve that path" stays distinguishable
    from "the controller refused this write".
    """
    if isinstance(error, Forbidden):
        return "api.err.NoPermission"
    for arg in getattr(error, "args", ()):
        if not isinstance(arg, dict):
            continue
        # V1 puts the reason in meta.msg; V2 answers a flat body with errorCode
        # and message and no meta at all.
        message = (arg.get("meta") or {}).get("msg") or arg.get("message") or arg.get("errorCode")
        if message:
            return str(message)
    return None


async def detect_unifi_os_pre_login(
    session: aiohttp.ClientSession,
    base_url: str,
    timeout: int = 5,
) -> Optional[bool]:
    """
    Detect UniFi OS BEFORE authentication using unauthenticated probes.

    This detection determines which auth endpoint to use:
    - UniFi OS: /api/auth/login
    - Standalone: /api/login

    Strategy:
    1. GET base URL - UniFi OS returns 200 with HTML, standalone redirects or errors
    2. Check for UniFi OS specific headers/behavior

    Args:
        session: Active aiohttp.ClientSession
        base_url: Base URL of controller (e.g., 'https://192.168.1.1:443')
        timeout: Detection timeout in seconds (default: 5)

    Returns:
        True: UniFi OS detected (use /api/auth/login)
        False: Standalone controller (use /api/login)
        None: Detection inconclusive
    """
    client_timeout = aiohttp.ClientTimeout(total=timeout)

    try:
        # Probe 1: GET base URL without following redirects
        # UniFi OS typically returns 200 OK with the web UI
        # Standalone controllers often redirect to /manage or return different status
        async with session.get(base_url, timeout=client_timeout, ssl=False, allow_redirects=False) as response:
            logger.debug(f"Pre-login probe {base_url}: status={response.status}")

            if response.status == 200:
                # UniFi OS returns 200 at base URL
                logger.debug("Pre-login detection: UniFi OS (200 at base URL)")
                return True
            elif response.status in (301, 302, 303, 307, 308):
                # Redirect typically indicates standalone controller
                location = response.headers.get("Location", "")
                logger.debug(f"Pre-login detection: redirect to {location}")
                # Could be standalone redirecting to /manage
                return False

    except asyncio.TimeoutError:
        logger.debug("Pre-login detection: timeout")
    except aiohttp.ClientError as e:
        logger.debug(f"Pre-login detection failed: {e}")
    except Exception as e:
        logger.debug(f"Pre-login detection unexpected error: {e}")

    return None


async def detect_with_retry(
    session: aiohttp.ClientSession,
    base_url: str,
    max_retries: int = 3,
    timeout: int = 5,
    pre_login: bool = False,
) -> Optional[bool]:
    """
    Detect UniFi OS with exponential backoff retry.

    Args:
        session: Active aiohttp.ClientSession
        base_url: Base URL of controller
        max_retries: Maximum retry attempts (default: 3)
        timeout: Detection timeout per attempt in seconds (default: 5)
        pre_login: If True, use unauthenticated detection for auth endpoint selection.
                   If False, use authenticated detection for API path verification.

    Returns:
        True: UniFi OS detected
        False: Standard controller detected
        None: Detection failed after all retries

    Implementation:
        - Retries up to max_retries times
        - Uses exponential backoff: 1s, 2s, 4s, ...
        - Logs retry attempts at debug level
        - Returns None if all attempts fail
    """
    detect_func = detect_unifi_os_pre_login if pre_login else detect_unifi_os_proactively

    for attempt in range(max_retries):
        try:
            result = await detect_func(session, base_url, timeout)
            if result is not None:
                return result
        except Exception as e:
            if attempt < max_retries - 1:
                delay = 2**attempt  # Exponential backoff: 1s, 2s, 4s
                logger.debug(f"Detection attempt {attempt + 1}/{max_retries} failed: {e}. Retrying in {delay}s...")
                await asyncio.sleep(delay)
            else:
                logger.warning(f"Detection failed after {max_retries} attempts: {e}")

    return None


async def _probe_endpoint(
    session: aiohttp.ClientSession,
    url: str,
    timeout: aiohttp.ClientTimeout,
    endpoint_name: str,
) -> bool:
    """
    Probe a single UniFi endpoint to check if it responds successfully.

    Args:
        session: Active aiohttp.ClientSession for making requests
        url: Full URL to probe
        timeout: Request timeout configuration
        endpoint_name: Human-readable name for logging (e.g., "UniFi OS", "standard")

    Returns:
        True if endpoint responds with 200 and valid JSON containing "data" key
        False otherwise
    """
    try:
        logger.debug(f"Probing {endpoint_name} endpoint: {url}")

        async with session.get(url, timeout=timeout, ssl=False) as response:
            if response.status == 200:
                try:
                    data = await response.json()
                    if "data" in data:
                        logger.debug(f"{endpoint_name} endpoint responded successfully")
                        return True
                except Exception as e:
                    logger.debug(f"{endpoint_name} endpoint returned 200 but invalid JSON: {e}")
    except asyncio.TimeoutError:
        logger.debug(f"{endpoint_name} endpoint probe timed out")
    except aiohttp.ClientError as e:
        logger.debug(f"{endpoint_name} endpoint probe failed: {e}")
    except Exception as e:
        logger.debug(f"Unexpected error probing {endpoint_name} endpoint: {e}")

    return False


async def detect_unifi_os_proactively(
    session: aiohttp.ClientSession, base_url: str, timeout: int = 5
) -> Optional[bool]:
    """
    Detect if controller is UniFi OS by testing endpoint variants.

    Probes both UniFi OS (/proxy/network/api/self/sites) and standard
    (/api/self/sites) endpoints to empirically determine path requirement.

    Args:
        session: Active aiohttp.ClientSession for making requests
        base_url: Base URL of controller (e.g., 'https://192.168.1.1:443')
        timeout: Detection timeout in seconds (default: 5)

    Returns:
        True: UniFi OS detected (requires /proxy/network prefix)
        False: Standard controller detected (uses /api paths)
        None: Detection failed, fall back to aiounifi's check_unifi_os()

    Implementation Notes:
        - Tries UniFi OS endpoint first (newer controllers)
        - Falls back to standard endpoint if UniFi OS fails
        - Returns None if both fail (timeout, network error, etc.)
        - Per FR-012: If both succeed, prefers direct (returns False)
    """
    client_timeout = aiohttp.ClientTimeout(total=timeout)

    # Probe both endpoints
    unifi_os_url = f"{base_url}/proxy/network/api/self/sites"
    standard_url = f"{base_url}/api/self/sites"

    unifi_os_result = await _probe_endpoint(session, unifi_os_url, client_timeout, "UniFi OS")
    standard_result = await _probe_endpoint(session, standard_url, client_timeout, "standard")

    # Determine result based on probe outcomes
    if unifi_os_result and standard_result:
        # FR-012: Both succeed, prefer direct (standard)
        logger.info("Both endpoints succeeded - preferring standard (direct) paths")
        return False
    elif unifi_os_result:
        logger.info("Detected UniFi OS controller (proxy paths required)")
        return True
    elif standard_result:
        logger.info("Detected standard controller (direct paths)")
        return False
    else:
        logger.warning("Auto-detection failed - both endpoints unsuccessful")
        return None


def _refuse_http_errors(connectivity: Any) -> None:
    """Make an HTTP error an error.

    aiounifi raises for 401, 403, 404, 429, 502 and 503 only. A 500 or a 504 comes
    back as an empty answer, which reads as "nothing there" and, after a write, as
    "accepted". It also looks for the reason only in the format of the API that was
    asked, so one stated in the other format passes for data.
    """
    send = connectivity._request

    async def checked(method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        response, body = await send(method, url, *args, **kwargs)
        # The root page is only looked at to tell UniFi OS apart; its status means nothing else.
        if response.status < 400 or url.rstrip("/") == str(connectivity.config.url).rstrip("/"):
            return response, body
        answer, reason = _stated_reason(body)
        if response.status >= 500:  # the controller's trouble, not a refusal of this request
            raise RequestError(f"Call {url} received {response.status}{f' ({reason})' if reason else ''}")
        if reason:
            raise ERRORS.get(reason, AiounifiException)(answer)
        raise ResponseError(f"Call {url} received {response.status}")

    connectivity._request = checked


def _stated_reason(body: Any) -> tuple[Any, Optional[str]]:
    """(decoded body, reason) of an error answer, whichever of the two APIs' formats it uses."""
    try:
        answer = json.loads(body)
    except (TypeError, ValueError):
        return None, None
    meta = answer.get("meta") if isinstance(answer, dict) else None
    if isinstance(meta, dict) and meta.get("rc") == "error":
        return answer, str(meta.get("msg") or "no reason given")
    if isinstance(answer, dict) and "errorCode" in answer:
        return answer, str(answer.get("message") or answer["errorCode"])
    return answer, None


def _payload(api_request: Any, response: Any, return_raw: bool) -> Any:
    """What the caller gets. aiounifi answers `{}` when the body was not JSON.

    Only a V2 write may legitimately have no body; anywhere else it means
    something other than the controller's API answered.
    """
    if response == {} and not (isinstance(api_request, ApiRequestV2) and api_request.method.lower() != "get"):
        raise ResponseError(f"Call {api_request.path} was not answered by the controller's API")
    return response if return_raw else (response or {}).get("data")


class ConnectionManager:
    """Manages the connection and session with the Unifi Network Controller."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 443,
        site: str = "default",
        verify_ssl: bool = False,
        cache_timeout: int = 30,
        max_retries: int = 3,
        retry_delay: int = 5,
    ):
        """Initialize the Connection Manager."""
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.site = site
        # `site` follows the request in flight; a call that names no site must not.
        self.default_site = site
        self.verify_ssl = verify_ssl
        self.cache_timeout = cache_timeout
        self._max_retries = max_retries
        self._retry_delay = retry_delay
        self.controller: Optional[Controller] = None
        self._aiohttp_session: Optional[aiohttp.ClientSession] = None
        self._initialized = False
        self._connect_lock = asyncio.Lock()
        self._login_rejections = 0
        self._login_blocked_until = 0.0
        self._login_rejection_reason = ""
        self._cache: Dict[str, Any] = {}
        self._last_cache_update: Dict[str, float] = {}

        # Path detection state
        self._unifi_os_override: Optional[bool] = None
        """
        Override for is_unifi_os flag:
        - None: Use aiounifi's detection (no override)
        - True: Force UniFi OS paths (/proxy/network)
        - False: Force standard paths (/api)
        """

        # Site NAME → ID mapping cache (CRÍTICO: UniFi API usa ID, não nome)
        self._site_name_to_id: Dict[str, str] = {}
        """
        Mapeamento de display name → site slug, **restrito à whitelist**.
        Exemplo: {"Grupo Acme": "grupoacme"}
        Carregado via _load_site_mappings() após autenticação.
        """

        self._all_site_name_to_id: Dict[str, str] = {}
        """
        Mapeamento display name → site slug de **todos** os sites do controlador,
        independentemente da whitelist.

        Existe para distinguir dois erros que antes se confundiam:
        - site inexistente no controlador  -> 404 SITE_NOT_FOUND
        - site existente, fora da whitelist -> 403 SITE_ACCESS_DENIED
        Nunca é exposto a tools; serve apenas para classificar o erro.
        """

        self._sites_by_slug: Dict[str, Dict[str, str]] = {}
        """
        Registro completo por slug: {slug: {"_id", "name" (slug), "desc" (display)}}.
        Guarda o _id real (ObjectId) do site, que o slug NÃO é.
        Restrito à whitelist, como _site_name_to_id.
        """

        self._request_lock = asyncio.Lock()
        """
        Serializa requests porque o site alvo é estado do Controller compartilhado
        (`connectivity.config.site`). Sem esse lock, uma chamada com site=X trocaria
        o site por baixo de uma chamada concorrente com site=Y.
        """

    @property
    def url_base(self) -> str:
        proto = "https"
        return f"{proto}://{self.host}:{self.port}"

    def _login_blocked_for(self) -> int:
        """Seconds left before another login may be tried; 0 when allowed."""
        return max(0, int(self._login_blocked_until - time.monotonic() + 0.999))

    def _register_login_rejection(self, reason: str) -> None:
        self._login_rejections += 1
        wait = min(LOGIN_BACKOFF_BASE * 2 ** (self._login_rejections - 1), LOGIN_BACKOFF_MAX)
        self._login_blocked_until = time.monotonic() + wait
        self._login_rejection_reason = reason
        logger.error(f"Controller rejected the login ({reason}). No new attempt for {wait}s, to avoid locking the account.")

    def _not_connected_error(self) -> ConnectionError:
        wait = self._login_blocked_for()
        if wait:
            return ConnectionError(
                f"The controller rejected the login ({self._login_rejection_reason}). Next attempt in {wait}s. "
                "Check UNIFI_USERNAME and UNIFI_PASSWORD."
            )
        return ConnectionError("Unifi Controller is not connected.")

    async def _login(self) -> None:
        """Log in, telling a refused login apart from an unreachable controller."""
        try:
            await self.controller.login()
        except RequestError:
            raise  # not reached, or still starting up
        except ResponseError as e:
            if "received 404" in str(e):
                raise  # not the login page of this kind of controller
            if "received 429" in str(e):
                raise LoginRejectedError("too many login attempts") from e
            raise LoginRejectedError(f"HTTP {str(e).rsplit(' ', 1)[-1]}") from e
        except AiounifiException as e:  # answered and refused, whatever the reason
            raise LoginRejectedError(type(e).__name__) from e
        self._login_rejections = 0
        self._login_blocked_until = 0.0

    async def initialize(self) -> bool:
        """Initialize the controller connection (correct for attached aiounifi version)."""
        if self._initialized and self.controller and self._aiohttp_session and not self._aiohttp_session.closed:
            return True

        async with self._connect_lock:
            if self._initialized and self.controller and self._aiohttp_session and not self._aiohttp_session.closed:
                return True

            if wait := self._login_blocked_for():
                logger.warning(f"Login attempt skipped: the last one was rejected, {wait}s left.")
                return False

            logger.info(f"Attempting to connect to Unifi controller at {self.host}...")
            for attempt in range(self._max_retries):
                session_created = False
                try:
                    if self.controller:
                        self.controller = None
                    if self._aiohttp_session and not self._aiohttp_session.closed:
                        await self._aiohttp_session.close()
                        self._aiohttp_session = None

                    connector = aiohttp.TCPConnector(ssl=False if not self.verify_ssl else None)
                    self._aiohttp_session = aiohttp.ClientSession(
                        connector=connector, cookie_jar=aiohttp.CookieJar(unsafe=True)
                    )
                    session_created = True

                    # Controller type detection/override configuration
                    # Two-phase detection:
                    # 1. Pre-login: Determines auth endpoint (/api/auth/login vs /api/login)
                    # 2. Post-login: Verifies API path prefix (/proxy/network/api vs /api)
                    # See: https://github.com/sirkirby/unifi-network-mcp/issues/33
                    from src.bootstrap import UNIFI_CONTROLLER_TYPE

                    if UNIFI_CONTROLLER_TYPE == "proxy":
                        self._unifi_os_override = True
                        logger.info("Controller type forced to UniFi OS (proxy) via config")
                    elif UNIFI_CONTROLLER_TYPE == "direct":
                        self._unifi_os_override = False
                        logger.info("Controller type forced to standard (direct) via config")
                    elif UNIFI_CONTROLLER_TYPE == "auto":
                        # Phase 1: Pre-login detection (unauthenticated)
                        # Determines which auth endpoint to use
                        if self._unifi_os_override is None:
                            detected = await detect_with_retry(
                                self._aiohttp_session,
                                self.url_base,
                                max_retries=3,
                                timeout=5,
                                pre_login=True,  # Use unauthenticated detection
                            )
                            if detected is not None:
                                self._unifi_os_override = detected
                                mode = "UniFi OS (proxy)" if detected else "standard (direct)"
                                logger.info(f"Pre-login auto-detected controller type: {mode}")
                            else:
                                # Pre-login detection inconclusive - aiounifi will try its own detection
                                # Show helpful message for troubleshooting
                                logger.warning(
                                    "Pre-login detection inconclusive, deferring to aiounifi. "
                                    "If login fails, try setting UNIFI_CONTROLLER_TYPE=proxy for UniFi OS devices."
                                )
                        else:
                            logger.debug(f"Using cached detection result: {self._unifi_os_override}")

                    config = Configuration(
                        session=self._aiohttp_session,
                        host=self.host,
                        username=self.username,
                        password=self.password,
                        port=self.port,
                        site=self.site,
                        # aiounifi defaults to False: without this, verify_ssl=true checked nothing.
                        ssl_context=ssl.create_default_context() if self.verify_ssl else False,
                    )

                    self.controller = Controller(config=config)
                    _refuse_http_errors(self.controller.connectivity)

                    # Apply pre-login detection result BEFORE login to ensure correct auth endpoint
                    # aiounifi uses /api/auth/login for UniFi OS, /api/login for standalone
                    if self._unifi_os_override is not None:
                        self.controller.connectivity.is_unifi_os = self._unifi_os_override
                        logger.debug(f"Pre-login is_unifi_os set to: {self._unifi_os_override}")

                    await self._login()

                    # Phase 2: Post-login verification (authenticated)
                    # Verify API path prefix works correctly after successful login
                    if UNIFI_CONTROLLER_TYPE == "auto" and self._unifi_os_override is not None:
                        post_login_detected = await detect_with_retry(
                            self._aiohttp_session,
                            self.url_base,
                            max_retries=2,
                            timeout=5,
                            pre_login=False,  # Use authenticated detection
                        )
                        if post_login_detected is not None and post_login_detected != self._unifi_os_override:
                            # Post-login detection differs - update override
                            logger.warning(
                                f"Post-login detection differs from pre-login: "
                                f"pre={self._unifi_os_override}, post={post_login_detected}. "
                                f"Using post-login result."
                            )
                            self._unifi_os_override = post_login_detected
                        elif post_login_detected is not None:
                            logger.debug("Post-login detection confirmed pre-login result")

                    self._initialized = True
                    logger.info(f"Successfully connected to Unifi controller at {self.host} for site '{self.site}'")
                    self._invalidate_cache()

                    # CRÍTICO: Carregar mapeamento NAME → ID após autenticação
                    await self._load_site_mappings()

                    return True

                except LoginRejectedError as e:
                    self._register_login_rejection(str(e))
                    if session_created and self._aiohttp_session and not self._aiohttp_session.closed:
                        await self._aiohttp_session.close()
                    self._aiohttp_session = None
                    self._initialized = False
                    self.controller = None
                    return False
                except (
                    LoginRequired,
                    RequestError,
                    ResponseError,
                    asyncio.TimeoutError,
                    aiohttp.ClientError,
                ) as e:
                    logger.warning(f"Connection attempt {attempt + 1} failed: {e}")
                    if session_created and self._aiohttp_session and not self._aiohttp_session.closed:
                        await self._aiohttp_session.close()
                        self._aiohttp_session = None
                    self.controller = None
                    if attempt < self._max_retries - 1:
                        await asyncio.sleep(self._retry_delay)
                    else:
                        logger.error(f"Failed to initialize Unifi controller after {self._max_retries} attempts: {e}")
                        self._initialized = False
                        return False
                except Exception as e:
                    logger.error(
                        f"Unexpected error during controller initialization: {e}",
                        exc_info=True,
                    )
                    if session_created and self._aiohttp_session and not self._aiohttp_session.closed:
                        await self._aiohttp_session.close()
                        self._aiohttp_session = None
                    self._initialized = False
                    self.controller = None
                    return False
            return False

    async def _load_site_mappings(self) -> None:
        """
        Carrega mapeamento de site NAME → ID do controller.

        CRÍTICO: UniFi API usa site ID (campo 'name') nas URLs, não o display name (campo 'desc').
        Exemplo:
        - Site ID: 'grupoacme' (usado em /api/s/grupoacme/...)
        - Display Name: 'Grupo Acme' (nome legível)

        Este método:
        1. Busca todos os sites do controller (/api/self/sites)
        2. Filtra pela whitelist (ALLOWED_SITES) quando configurada
        3. Constrói mapeamento: {display_name: site_id}
        4. SEGURANÇA: Não expõe sites fora da whitelist
        """
        try:
            # Obter whitelist configurada (None = ALL)
            allowed_sites = ALLOWED_SITES

            # Endpoint para listar todos os sites
            api_path = "/api/self/sites"
            url = f"{self.url_base}{api_path}"

            logger.debug(f"Buscando lista de sites em: {url}")

            # Fazer request HTTP direto (antes de self.controller.site estar configurado)
            async with self._aiohttp_session.get(url) as response:
                if response.status != 200:
                    logger.error(f"Falha ao buscar sites: HTTP {response.status}")
                    return

                data = await response.json()

                if not isinstance(data, dict) or "data" not in data:
                    logger.error(f"Resposta inválida do controller: {data}")
                    return

                sites = data["data"]
                logger.debug(f"Controller retornou {len(sites)} sites")

                # Reconstrói do zero: reconexão não pode acumular entradas velhas.
                self._site_name_to_id.clear()
                self._all_site_name_to_id.clear()
                self._sites_by_slug.clear()

                # Construir mapeamento NAME → ID (apenas sites na whitelist se houver)
                mapping_count = 0
                for site in sites:
                    slug = site.get("name")  # Campo 'name' = slug usado nos paths da API
                    display_name = site.get("desc")  # Campo 'desc' = nome legível
                    object_id = site.get("_id")  # ObjectId real do site

                    if not slug or not display_name:
                        logger.warning("Site sem slug ou display name; ignorado")
                        continue

                    # Todos os sites do controlador, para classificar 404 vs 403.
                    self._all_site_name_to_id[display_name] = slug

                    # SEGURANÇA: Apenas expor sites na whitelist quando houver
                    if allowed_sites is not None and display_name not in allowed_sites:
                        logger.debug(f"Site '{display_name}' fora da whitelist (existe, não exposto)")
                        continue

                    self._site_name_to_id[display_name] = slug
                    self._sites_by_slug[slug] = {
                        "_id": object_id or slug,
                        "name": slug,
                        "desc": display_name,
                    }
                    mapping_count += 1
                    logger.info(f"Mapeado: '{display_name}' → '{slug}'")

                logger.info(f"Mapeamento NAME→ID carregado: {mapping_count} sites permitidos" if allowed_sites else f"Mapeamento NAME→ID carregado: {mapping_count} sites (ALL-SITES)")

                if mapping_count == 0 and allowed_sites is not None:
                    logger.warning(
                        f"ATENÇÃO: Nenhum site da whitelist encontrado no controller! "
                        f"Whitelist: {allowed_sites}"
                    )

        except Exception as e:
            logger.error(f"Erro ao carregar mapeamento de sites: {e}", exc_info=True)

    async def ensure_connected(self) -> bool:
        """Ensure the controller is connected, attempting to reconnect if necessary."""

        if not self._initialized or not self.controller or not self._aiohttp_session or self._aiohttp_session.closed:
            logger.warning("Controller not initialized or session lost/closed, attempting to reconnect...")
            return await self.initialize()

        try:
            internal_session = self.controller.connectivity.config.session
            if internal_session.closed:
                logger.warning(
                    "Controller session found closed (via connectivity.config.session), attempting to reconnect..."
                )
                return await self.initialize()
        except AttributeError:
            logger.debug("connectivity.config.session attribute not found – skipping additional session check.")

        return True

    async def cleanup(self):
        """Clean up resources and close connections."""
        if self._aiohttp_session and not self._aiohttp_session.closed:
            await self._aiohttp_session.close()
            logger.info("aiohttp session closed.")
        self._initialized = False
        self.controller = None
        self._aiohttp_session = None
        self._cache = {}
        self._last_cache_update = {}
        logger.info("Unifi connection manager resources cleared.")

    # --- Site scoping -----------------------------------------------------

    def _apply_site(self, slug: str) -> None:
        """Point the controller at `slug` without touching the cache.

        Deliberately does NOT invalidate the cache: every cache key already
        carries the target site, so wiping it on each swap only destroys
        useful entries. Only `set_site()` (an explicit, durable change of the
        default site) invalidates.
        """
        if self.controller and hasattr(self.controller.connectivity, "config"):
            self.controller.connectivity.config.site = slug
        self.site = slug

    def resolve_slug(self, site: Optional[str]) -> Optional[str]:
        """Translate a display name into the slug the API path needs.

        Accepts a slug already (returned unchanged) or a display name from the
        whitelist. Unknown values pass through so the caller's own validation
        produces the error, not this helper.
        """
        if not site:
            return None
        if site in self._site_name_to_id:
            return self._site_name_to_id[site]
        return site

    def site_exists_on_controller(self, site: str) -> bool:
        """True when `site` exists on the controller, whitelisted or not.

        Used to tell "site does not exist" (404) apart from "site exists but is
        not allowed" (403). Does not reveal the non-whitelisted names.
        """
        if site in self._sites_by_slug or site in self._site_name_to_id:
            return True
        if site in self._all_site_name_to_id:
            return True
        return site in set(self._all_site_name_to_id.values())

    async def request(
        self,
        api_request: ApiRequest | ApiRequestV2,
        return_raw: bool = False,
        site: Optional[str] = None,
    ) -> Any:
        """Make a request to the controller API, optionally scoped to a site.

        Args:
            api_request: The aiounifi request object.
            return_raw: Return the full envelope ({"meta", "data"}) instead of
                just the `data` payload.
            site: Slug (or whitelisted display name) to run this single request
                against. The previous site is always restored, including on
                error, and the whole request is serialised so a concurrent call
                cannot observe the swapped site.
        """
        # Every manager reaches the controller through here, so this is the one
        # place a re-targeting path or site can be refused for all of them --
        # before connecting, so a refused path never touches the controller.
        check_request_path(api_request.path)
        refuse_masked_values(api_request.data)

        if not await self.ensure_connected() or not self.controller:
            raise self._not_connected_error()

        # Resolved after connecting: the display-name map is loaded there.
        # aiounifi places the slug in the path (`/api/s/<slug>`, V2
        # `/v2/api/site/<slug>`), so it gets the same treatment as an id.
        target_slug = self.resolve_slug(site)
        if target_slug:
            site_slug(target_slug)

        async with self._request_lock:
            previous_site = self.site
            swapped = False
            if target_slug and target_slug != previous_site:
                self._apply_site(target_slug)
                swapped = True
            try:
                return await self._request_locked(api_request, return_raw)
            except Exception as e:
                self._hide_address(e)
                raise
            finally:
                if swapped:
                    self._apply_site(previous_site)

    def _hide_address(self, error: BaseException) -> None:
        """Take the controller's address out of an error: aiounifi quotes the whole URL and tools return the text."""
        def clean(text: str) -> str:
            # asyncio adds the resolved address: [Connect call failed ('10.0.0.1', 8443)]
            text = re.sub(r"\s*\[(?:Connect call failed|Multiple exceptions).*\]", "", text, flags=re.DOTALL)
            for address in (self.url_base, f"{self.host}:{self.port}", str(self.host)):
                text = text.replace(address, "" if address == self.url_base else "the controller")
            return text

        error.args = tuple(clean(a) if isinstance(a, str) else a for a in error.args)

    async def _request_locked(self, api_request: ApiRequest | ApiRequestV2, return_raw: bool = False) -> Any:
        """Perform the request. Caller holds `_request_lock` and owns site state."""
        if not self.controller:  # another request failed to log in again while this one waited
            raise self._not_connected_error()
        # Apply override if we have better detection (FR-003: use cached detection)
        original_is_unifi_os = None
        # O relogin troca (ou zera, se falhar) self.controller: a restauração no finally
        # vale para o controlador que foi alterado aqui.
        controlador_alterado = self.controller
        if self._unifi_os_override is not None:
            original_is_unifi_os = self.controller.connectivity.is_unifi_os
            if original_is_unifi_os != self._unifi_os_override:
                logger.debug(
                    f"Overriding is_unifi_os from {original_is_unifi_os} to {self._unifi_os_override} for this request"
                )
                self.controller.connectivity.is_unifi_os = self._unifi_os_override

        # aiounifi's own retry is off: it logs in and repeats without a limit when an
        # endpoint keeps answering 401. The single retry below covers an expired session.
        self.controller.connectivity.can_retry_login = False

        # `controller.request` already returns the full envelope ({"meta", "data"}).
        # `return_raw` therefore only decides whether we unwrap it -- the old code
        # called `connectivity._request`, whose signature is (method, url, ...) and
        # which raised TypeError for every caller that asked for a raw response.
        request_method = self.controller.request

        try:
            # Diagnostics: capture timing and payloads without leaking secrets
            start_ts = _time.perf_counter()
            response = await request_method(api_request)
            duration_ms = (_time.perf_counter() - start_ts) * 1000.0
            try:
                from src.utils.diagnostics import (
                    diagnostics_enabled,
                    log_api_request,
                )  # lazy import to avoid cycles

                if diagnostics_enabled():
                    payload = getattr(api_request, "json", None) or getattr(api_request, "data", None)
                    log_api_request(
                        api_request.method,
                        api_request.path,
                        payload,
                        response,
                        duration_ms,
                        True,
                    )
            except Exception:
                pass
            return _payload(api_request, response, return_raw)

        except LoginRequired:
            logger.warning("Login required detected during request, attempting re-login...")
            # Sem isto, initialize() volta na hora (já "inicializado", sessão aberta): o
            # relogin não acontece e a nova tentativa repete o cookie vencido (401).
            self._initialized = False
            if await self.initialize():
                if not self.controller:
                    raise ConnectionError("Re-login failed, controller not available.")
                # O relogin troca o controlador e fecha a sessão antiga: a nova tentativa
                # tem de sair do controlador novo, não do método ligado ao antigo.
                self.controller.connectivity.can_retry_login = False
                request_method = self.controller.request
                logger.info("Re-login successful, retrying original request...")
                try:
                    start_ts = _time.perf_counter()
                    retry_response = await request_method(api_request)
                    duration_ms = (_time.perf_counter() - start_ts) * 1000.0
                    try:
                        from src.utils.diagnostics import (
                            diagnostics_enabled,
                            log_api_request,
                        )

                        if diagnostics_enabled():
                            payload = getattr(api_request, "json", None) or getattr(api_request, "data", None)
                            log_api_request(
                                api_request.method,
                                api_request.path,
                                payload,
                                retry_response,
                                duration_ms,
                                True,
                            )
                    except Exception:
                        pass
                    return _payload(api_request, retry_response, return_raw)
                except Exception as retry_e:
                    logger.error(
                        f"API request failed even after re-login: {api_request.method.upper()} {api_request.path} - {retry_e}"
                    )
                    raise retry_e from None
            else:
                if self._login_blocked_for():
                    raise self._not_connected_error()
                raise ConnectionError("Re-login failed, cannot proceed with request.")
        except (RequestError, ResponseError, aiohttp.ClientError) as e:
            logger.error(f"API request error: {api_request.method.upper()} {api_request.path} - {e}")
            reason = _controller_reason(e)
            if reason:
                raise ControllerRefusedError(
                    f"{api_request.method.upper()} {api_request.path}", reason, site=self.site
                ) from e
            try:
                from src.utils.diagnostics import diagnostics_enabled, log_api_request

                if diagnostics_enabled():
                    payload = getattr(api_request, "json", None) or getattr(api_request, "data", None)
                    log_api_request(
                        api_request.method,
                        api_request.path,
                        payload,
                        {"error": str(e)},
                        0.0,
                        False,
                    )
            except Exception:
                pass
            raise
        except Exception as e:
            logger.error(
                f"Unexpected error during API request: {api_request.method.upper()} {api_request.path} - {e}",
                exc_info=True,
            )
            reason = _controller_reason(e)
            if reason:
                raise ControllerRefusedError(
                    f"{api_request.method.upper()} {api_request.path}", reason, site=self.site
                ) from e
            try:
                from src.utils.diagnostics import diagnostics_enabled, log_api_request

                if diagnostics_enabled():
                    payload = getattr(api_request, "json", None) or getattr(api_request, "data", None)
                    log_api_request(
                        api_request.method,
                        api_request.path,
                        payload,
                        {"error": str(e)},
                        0.0,
                        False,
                    )
            except Exception:
                pass
            raise
        finally:
            # Always restore original value (FR-003: maintain session state)
            if original_is_unifi_os is not None and controlador_alterado is not None:
                controlador_alterado.connectivity.is_unifi_os = original_is_unifi_os

    async def request_unsited(
        self,
        path: str,
        method: str = "get",
        data: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """Call a controller-level endpoint, i.e. one that is not under a site.

        `ApiRequest.full_path()` unconditionally prefixes `/api/s/<site>`, so a
        controller-level path handed to `request()` becomes
        `/api/s/default/api/self/sites` and the controller answers
        `api.err.InvalidObject`. That error was previously read as "aiounifi
        cannot call this endpoint"; the endpoint is fine, the path was being
        built wrong.

        Applies to `/api/self/sites`, `/api/stat/admin` and `/status`.
        """
        check_request_path(path)
        if not await self.ensure_connected() or not self._aiohttp_session:
            raise self._not_connected_error()

        prefix = "/proxy/network" if self._unifi_os_override else ""
        url = f"{self.url_base}{prefix}{path}"
        async with self._aiohttp_session.request(method.upper(), url, json=data) as response:
            if response.status != 200:
                raise ResponseError(f"Call {path} received {response.status}")
            payload = await response.json()
        return payload.get("data") if isinstance(payload, dict) else payload

    async def request_bytes(
        self,
        path: str,
        method: str = "post",
        data: Optional[Dict[str, Any]] = None,
        site: Optional[str] = None,
    ) -> Optional[bytes]:
        """Fetch a binary body (e.g. a controller backup) from a site path.

        aiounifi decodes a response only when its content type is JSON, so a
        binary download through `request()` silently yields an empty dict. This
        goes straight to the session instead.
        """
        check_request_path(path)
        if not await self.ensure_connected() or not self._aiohttp_session:
            raise self._not_connected_error()

        target_slug = site_slug(self.resolve_slug(site) or self.default_site)
        prefix = "/proxy/network" if self._unifi_os_override else ""
        url = f"{self.url_base}{prefix}/api/s/{target_slug}{path}"
        try:
            async with self._request_lock:  # logging in again closes the session other requests use
                for attempt in (1, 2):
                    async with self._aiohttp_session.request(method.upper(), url, json=data) as response:
                        if response.status == 200:
                            return await response.read()
                        if response.status != 401 or attempt == 2:
                            logger.error(f"Binary request {method.upper()} {path} failed: HTTP {response.status}")
                            return None
                    # The session expired: this path bypasses aiounifi, so nothing else logs in again.
                    self._initialized = False
                    if not await self.initialize() or not self._aiohttp_session:
                        raise self._not_connected_error()
                return None
        except Exception as e:
            logger.error(f"Binary request {method.upper()} {path} failed: {e}")
            return None

    # --- Cache Management ---

    def _update_cache(self, key: str, data: Any, timeout: Optional[int] = None):
        """Update the cache with new data."""
        self._cache[key] = data
        self._last_cache_update[key] = time.time()
        logger.debug(f"Cache updated for key '{key}' with timeout {timeout or self.cache_timeout}s")

    def _is_cache_valid(self, key: str, timeout: Optional[int] = None) -> bool:
        """Check if the cache for a given key is still valid."""
        if key not in self._cache or key not in self._last_cache_update:
            return False

        effective_timeout = timeout if timeout is not None else self.cache_timeout
        current_time = time.time()
        last_update = self._last_cache_update[key]

        is_valid = (current_time - last_update) < effective_timeout
        logger.debug(
            f"Cache check for key '{key}': {'Valid' if is_valid else 'Expired'} (Timeout: {effective_timeout}s)"
        )
        return is_valid

    def get_cached(self, key: str, timeout: Optional[int] = None) -> Optional[Any]:
        """Get data from cache if valid. Always a miss inside a read-modify-write."""
        if writes_held():
            return None
        if self._is_cache_valid(key, timeout):
            logger.debug(f"Cache hit for key '{key}'")
            return self._cache[key]
        logger.debug(f"Cache miss for key '{key}'")
        return None

    def _invalidate_cache(self, prefix: Optional[str] = None):
        """Invalidate cache entries, optionally by prefix."""
        if prefix:
            keys_to_remove = [k for k in self._cache if k.startswith(prefix)]
            for key in keys_to_remove:
                del self._cache[key]
                if key in self._last_cache_update:
                    del self._last_cache_update[key]
            logger.debug(f"Invalidated cache for keys starting with '{prefix}'")
        else:
            self._cache = {}
            self._last_cache_update = {}
            logger.debug("Invalidated entire cache")

    async def set_site(self, site: str):
        """
        Atualiza o site alvo e invalida cache relevante.

        CRÍTICO: Este método agora aceita display name e resolve para site ID automaticamente.

        Args:
            site: Display name do site (ex: 'Grupo Acme')
                  ou site ID direto (ex: 'grupoacme')

        Fluxo:
        1. Verifica se 'site' é um display name no mapeamento
        2. Se sim, resolve para site ID
        3. Se não, assume que já é site ID
        4. Aplica o site ID no controller

        Note: Este método tenta troca dinâmica. Estabilidade completa pode requerer
        re-inicialização do connection manager ou restart do servidor.
        """
        if not self.controller or not hasattr(self.controller.connectivity, "config"):
            logger.warning("Cannot set site dynamically, controller or config not available.")
            return

        # CRÍTICO: Resolver display name → site slug
        site_id = self.resolve_slug(site) or site
        self.default_site = site_id
        if site_id != site:
            logger.info(f"Resolvido display name '{site}' → slug '{site_id}'")

        self._apply_site(site_id)
        self._invalidate_cache()
        logger.info(f"Site padrão alterado para '{site_id}'. Cache invalidado.")
