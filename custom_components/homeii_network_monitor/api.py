from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote

from aiohttp import ClientError, ClientSession


class HomeiiApiClientError(Exception):
    """Raised when the HOMEii API cannot be reached."""


class HomeiiApiClient:
    def __init__(self, base_url: str, session: ClientSession, access_token: str = '') -> None:
        self._base_url = base_url.rstrip("/")
        self._session = session
        self._headers = {'Authorization': f'Bearer {access_token}'} if access_token else {}
        self.sync_identities = access_token.startswith('hii.identity.')

    async def _async_get_json(self, path: str) -> dict[str, Any]:
        url = f"{self._base_url}{path}"
        try:
            async with self._session.get(url, timeout=10, headers=self._headers,
                                         allow_redirects=not self.sync_identities) as response:
                response.raise_for_status()
                data = await response.json()
        except (ClientError, asyncio.TimeoutError, ValueError) as err:
            raise HomeiiApiClientError(f"Failed to fetch {url}") from err
        if not isinstance(data, dict):
            raise HomeiiApiClientError(f"Unexpected payload from {url}")
        return data

    async def async_fetch_status(self) -> dict[str, Any]:
        return await self._async_get_json("/api/status")

    async def async_fetch_dashboard(self) -> dict[str, Any]:
        return await self._async_get_json("/api/ha/dashboard")

    async def async_send_identities(self, records):
        if not self.sync_identities:
            return
        try:
            async with self._session.post(f"{self._base_url}/api/ha/identities", json=records,
                    headers=self._headers, allow_redirects=False, timeout=5) as response:
                if response.status != 200:
                    raise HomeiiApiClientError("Identity sync rejected")
        except (ClientError, asyncio.TimeoutError) as err:
            raise HomeiiApiClientError("Identity sync unavailable") from err

    async def async_send_metrics(self, key, rows):
        try:
            async with self._session.post(f"{self._base_url}/api/guard/receive", json={'rows':rows},
                    headers={'Authorization':'Bearer '+key},allow_redirects=False,timeout=5) as response:
                if response.status!=200:
                    raise HomeiiApiClientError('Service data rejected')
        except (ClientError,asyncio.TimeoutError) as err:
            raise HomeiiApiClientError('Service data unavailable') from err

    async def async_fetch_devices(self) -> dict[str, Any]:
        return await self._async_get_json("/api/devices")

    async def async_fetch_alerts(self) -> dict[str, Any]:
        return await self._async_get_json("/api/alerts?limit=200")

    async def async_fetch_availability(self) -> dict[str, Any]:
        return await self._async_get_json("/api/viewer/categories")

    async def async_fetch_diagnostics(self) -> dict[str, Any]:
        return await self._async_get_json("/api/ha/diagnostics")

    async def async_scan_now(self, mode: str = "manual") -> dict[str, Any]:
        return await self._async_get_json(f"/api/scan?mode={quote(mode, safe='')}")

    async def async_accept_all_new(self) -> dict[str, Any]:
        return await self._async_get_json("/api/accept_all")

    async def async_accept_device(self, ip: str) -> dict[str, Any]:
        return await self._async_get_json(f"/api/accept/{quote(ip, safe='')}")

    async def async_ignore_device(self, ip: str) -> dict[str, Any]:
        return await self._async_get_json(f"/api/ignore/{quote(ip, safe='')}")

    async def async_toggle_pinned(self, ip: str) -> dict[str, Any]:
        return await self._async_get_json(f"/api/toggle_pinned/{quote(ip, safe='')}")

    async def async_toggle_critical(self, ip: str) -> dict[str, Any]:
        return await self._async_get_json(f"/api/toggle_critical/{quote(ip, safe='')}")
