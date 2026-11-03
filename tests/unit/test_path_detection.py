"""Unit tests for UniFi OS path detection functionality.

Tests the proactive detection of controller type (UniFi OS vs Standard)
through empirical endpoint probing.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from src.managers.connection_manager import (
    ConnectionManager,
    detect_unifi_os_proactively,
    detect_with_retry,
)

BASE_URL = "https://192.168.1.1:443"
OK_PAYLOAD = {"meta": {"rc": "ok"}, "data": []}


class _FakeResponse:
    """The slice of aiohttp's response the probe reads: status and json()."""

    def __init__(self, outcome):
        self._outcome = outcome

    async def __aenter__(self):
        if isinstance(self._outcome, BaseException):
            raise self._outcome
        return self

    async def __aexit__(self, *exc_info):
        return False

    @property
    def status(self):
        return self._outcome[0]

    async def json(self):
        return self._outcome[1]


class _FakeSession:
    """Serves GETs by URL and records what was asked.

    Stands in for aioresponses, whose 0.7.x releases cannot build an
    aiohttp >= 3.14 ClientResponse (missing `stream_writer`): every mocked call
    then raised TypeError inside the probe, which swallowed it, so the
    "returns None" tests passed for the wrong reason.
    """

    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        return _FakeResponse(self.routes.get(url, (404, None)))


class TestPathDetection:
    """Test suite for UniFi OS automatic detection (FR-001, FR-002, FR-003)."""

    @pytest.mark.asyncio
    async def test_detects_unifi_os_correctly(self):
        """UniFi OS is detected when the proxy endpoint answers (FR-001, FR-010).

        The proxy path is probed first; the standard one is not needed.
        """
        session = _FakeSession({f"{BASE_URL}/proxy/network/api/self/sites": (200, OK_PAYLOAD)})

        result = await detect_unifi_os_proactively(session=session, base_url=BASE_URL, timeout=5)

        assert result is True, "Should detect UniFi OS when proxy endpoint succeeds"

    @pytest.mark.asyncio
    async def test_detects_standard_controller(self):
        """A standard controller is detected when only the direct path answers (FR-001)."""
        session = _FakeSession(
            {
                f"{BASE_URL}/proxy/network/api/self/sites": (404, None),
                f"{BASE_URL}/api/self/sites": (200, OK_PAYLOAD),
            }
        )

        result = await detect_unifi_os_proactively(session=session, base_url=BASE_URL, timeout=5)

        assert result is False, "Should detect standard controller when only direct path works"

    @pytest.mark.asyncio
    async def test_detection_failure_returns_none(self):
        """None (fall back to aiounifi) when both endpoints fail."""
        session = _FakeSession(
            {
                f"{BASE_URL}/proxy/network/api/self/sites": (404, None),
                f"{BASE_URL}/api/self/sites": (404, None),
            }
        )

        result = await detect_unifi_os_proactively(session=session, base_url=BASE_URL, timeout=5)

        assert result is None, "Should return None when both endpoints fail"
        # Without this, a probe that crashed before sending anything would
        # also return None and the test would pass for the wrong reason.
        assert set(session.requested) == set(session.routes)

    @pytest.mark.asyncio
    async def test_both_paths_succeed_prefers_direct(self):
        """When both paths answer, the direct path is preferred (FR-012)."""
        session = _FakeSession(
            {
                f"{BASE_URL}/proxy/network/api/self/sites": (200, OK_PAYLOAD),
                f"{BASE_URL}/api/self/sites": (200, OK_PAYLOAD),
            }
        )

        result = await detect_unifi_os_proactively(session=session, base_url=BASE_URL, timeout=5)

        assert result is False, "Should prefer direct path when both succeed (FR-012)"

    @pytest.mark.asyncio
    async def test_detection_timeout_handling(self):
        """Timeouts on both endpoints yield None, not an exception (SC-002, SC-005)."""
        session = _FakeSession(
            {
                f"{BASE_URL}/proxy/network/api/self/sites": asyncio.TimeoutError("Request timeout"),
                f"{BASE_URL}/api/self/sites": asyncio.TimeoutError("Request timeout"),
            }
        )

        result = await detect_unifi_os_proactively(session=session, base_url=BASE_URL, timeout=5)

        assert result is None, "Should return None when requests timeout"
        assert set(session.requested) == set(session.routes)

    @pytest.mark.asyncio
    async def test_detection_retries_with_exponential_backoff(self):
        """Test retry logic with exponential backoff delays (FR-008).

        FR-008: System MUST retry detection up to 3 times with exponential backoff (1s, 2s, 4s)

        Scenario:
        - First 2 attempts: Both endpoints fail (exception)
        - Third attempt: Standard endpoint succeeds (200)

        Expected:
        - Detection function called 3 times
        - Returns False (standard controller detected on 3rd try)
        - Exponential backoff delays observed (1s, 2s)
        """
        base_url = "https://192.168.1.1:443"
        call_count = 0

        async def mock_detect(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                # First 2 attempts fail
                raise aiohttp.ClientError("Connection error")
            else:
                # Third attempt succeeds - standard controller
                return False

        async with aiohttp.ClientSession() as session:
            with patch(
                "src.managers.connection_manager.detect_unifi_os_proactively",
                side_effect=mock_detect,
            ):
                with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
                    result = await detect_with_retry(session, base_url, max_retries=3, timeout=5)

                    # Verify result
                    assert result is False, "Should detect standard controller on 3rd attempt"
                    assert call_count == 3, "Should call detection function 3 times"

                    # Verify exponential backoff delays
                    assert mock_sleep.call_count == 2, "Should sleep twice (after 1st and 2nd failures)"
                    sleep_calls = [call.args[0] for call in mock_sleep.call_args_list]
                    assert sleep_calls == [1, 2], "Should use exponential backoff: 1s, 2s"

    @pytest.mark.asyncio
    async def test_detection_timeout_retries_then_fails(self):
        """Test that timeouts are retried and eventually fail gracefully (FR-008, FR-009).

        FR-008: System MUST retry detection up to 3 times
        FR-009: System MUST provide clear, actionable error messages

        Scenario:
        - All 3 attempts: Raise asyncio.TimeoutError

        Expected:
        - Detection function called 3 times
        - Returns None (fallback to aiounifi)
        - No exceptions raised (graceful failure)
        """
        base_url = "https://192.168.1.1:443"
        call_count = 0

        async def mock_detect(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            raise asyncio.TimeoutError("Request timeout")

        async with aiohttp.ClientSession() as session:
            with patch(
                "src.managers.connection_manager.detect_unifi_os_proactively",
                side_effect=mock_detect,
            ):
                with patch("asyncio.sleep", new_callable=AsyncMock):
                    result = await detect_with_retry(session, base_url, max_retries=3, timeout=5)

                    # Verify graceful failure
                    assert result is None, "Should return None after all retries fail"
                    assert call_count == 3, "Should attempt detection 3 times"

    @pytest.mark.asyncio
    async def test_detection_result_cached_for_session(self):
        """Test that detection only runs once per session (FR-011).

        FR-011: Detection result MUST be cached and MUST NOT re-run during session lifetime

        Scenario:
        - Create ConnectionManager
        - Call initialize() twice

        Expected:
        - First initialization runs detection (pre-login + post-login = 2 calls)
        - Second initialization skips detection (uses cached result)

        Note: Two-phase detection (pre-login + post-login verification) is expected
        behavior per issue #33 fix.
        """
        detection_call_count = 0

        async def mock_detect(*args, **kwargs):
            nonlocal detection_call_count
            detection_call_count += 1
            return True  # Simulate UniFi OS detection

        # Create connection manager
        manager = ConnectionManager(
            host="192.168.1.1",
            username="test_user",
            password="test_pass",
            port=443,
            site="default",
        )

        # Mock the Controller and login
        mock_controller = MagicMock()
        mock_controller.login = AsyncMock()
        mock_controller.connectivity = MagicMock()
        mock_controller.connectivity.is_unifi_os = False

        with patch("src.managers.connection_manager.detect_with_retry", side_effect=mock_detect):
            with patch(
                "src.managers.connection_manager.Controller",
                return_value=mock_controller,
            ):
                with patch("src.bootstrap.UNIFI_CONTROLLER_TYPE", "auto"):
                    # First initialization
                    result1 = await manager.initialize()
                    first_call_count = detection_call_count

                    # Verify first initialization succeeded
                    assert result1 is True, "First initialization should succeed"
                    # Two-phase detection: pre-login (1) + post-login verification (1) = 2 calls
                    assert first_call_count == 2, "Detection should run twice on first init (pre-login + post-login)"
                    assert manager._unifi_os_override is True, "Detection result should be cached"

                    # Reset initialized flag to force re-initialization logic
                    manager._initialized = False
                    if manager._aiohttp_session and not manager._aiohttp_session.closed:
                        await manager._aiohttp_session.close()

                    # Second initialization - should use cached result for pre-login
                    # but still run post-login verification
                    result2 = await manager.initialize()
                    second_call_count = detection_call_count

                    # Verify pre-login detection was cached (skipped), but post-login still runs
                    assert result2 is True, "Second initialization should succeed"
                    # Only post-login verification runs (pre-login uses cache) = 1 additional call
                    assert second_call_count == 3, "Only post-login detection should run on second init"
                    assert manager._unifi_os_override is True, "Cached result should be preserved"

        # Cleanup
        await manager.cleanup()
