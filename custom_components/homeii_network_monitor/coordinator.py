from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import HomeiiApiClient, HomeiiApiClientError
from .const import DOMAIN


class HomeiiDataUpdateCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    def __init__(
        self,
        hass: HomeAssistant,
        client: HomeiiApiClient,
        scan_interval: int,
        entry_id: str,
    ) -> None:
        super().__init__(
            hass,
            logger=logging.getLogger(__package__),
            name="HOMEii Network Monitor",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        self._entry_id = entry_id
        self._store = Store(hass, 1, f"{DOMAIN}.notifications.{entry_id}")
        self._cursor = None

    async def _deliver(self, data):
        if not data.get('notifications'):
            return
        if self._cursor is None:
            self._cursor = await self._store.async_load() or {}
        source = data['source']
        last = self._cursor.get(source, 0)
        if last >= data['notifications'][-1]['seq']:
            return
        titles = {'open':'New incident', 'escalate':'Awaiting response', 'recovered':'Recovered'}
        for alert in data['notifications']:
            if alert['seq'] <= last:
                continue
            key = f"homeii_{self._entry_id}_{source}_{alert['id']}"
            await self.hass.services.async_call('persistent_notification', 'create', {
                'title': 'HOMEii · ' + titles[alert['action']], 'message': alert['detail'],
                'notification_id': key}, blocking=True)
            self.hass.bus.async_fire('homeii_incident', {**alert, 'entry_id': self._entry_id})
            last = alert['seq']
        await self._store.async_save({**self._cursor, source: last})
        self._cursor[source] = last

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            dashboard = await self.client.async_fetch_dashboard()
        except HomeiiApiClientError as err:
            raise UpdateFailed(str(err)) from err
        try:
            await self._deliver(dashboard)
        except Exception as err:
            self.logger.warning("Incident delivery will retry (%s)", type(err).__name__)
        return {
            "status": dashboard.get("status", {}),
            "devices": dashboard.get("devices", []),
            "alerts": dashboard.get("alerts", []),
            "availability": dashboard.get("availability", {}),
        }
