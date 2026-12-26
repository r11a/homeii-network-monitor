from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry, entity_registry
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import HomeiiApiClient, HomeiiApiClientError
from .const import DOMAIN
from .identity import registry_matches
from . import rf_notify
from .telemetry import parse, rows


class HomeiiDataUpdateCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    def __init__(
        self,
        hass: HomeAssistant,
        client: HomeiiApiClient,
        scan_interval: int,
        entry_id: str,
        settings=None,
    ) -> None:
        super().__init__(
            hass,
            logger=logging.getLogger(__package__),
            name="HOMEII NETWORK MONITOR PRO",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        self._entry_id = entry_id
        self._store = Store(hass, 1, f"{DOMAIN}.notifications.{entry_id}")
        self._cursor = None
        self._last_targets = None
        self._last_identity_sync = 0
        self._service_key=(settings or {}).get('service_key','')
        self._extended = (settings or {}).get('extended_identity',False)
        self._mapping=parse((settings or {}).get('service_entities',''))
        mobile, due = rf_notify.settings(settings or {}, hass.config.time_zone)
        self.radio = rf_notify.RadioDelivery(mobile, due, Store(hass, 1, f"{DOMAIN}.rf.{entry_id}")) if mobile else None

    async def _radio_notifications(self, dashboard):
        if self.radio:
            try:
                await self.radio.update(dashboard, time.time(), self.hass.services.async_call)
            except Exception as err:
                self.logger.warning("5 GHz notification will retry (%s)", type(err).__name__)

    async def _sync_identities(self, dashboard):
        targets = dashboard.get('identity_targets')
        if not self.client.sync_identities or not isinstance(targets, dict) or len(targets) > 4096:
            return
        now = time.monotonic()
        if targets == self._last_targets and now - self._last_identity_sync < 300:
            return
        registry = device_registry.async_get(self.hass)
        entities = entity_registry.async_get(self.hass)
        records = registry_matches(targets, registry.devices.values(), self.hass.states.async_all('sensor'),
                                   lambda entity_id: getattr(entities.async_get(entity_id), 'device_id', None),
                                   extended=self._extended)
        await self.client.async_send_identities(records)
        self._last_targets = targets
        self._last_identity_sync = now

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
            await self._radio_notifications({})
            raise UpdateFailed(str(err)) from err
        await self._radio_notifications(dashboard)
        try:
            await self._deliver(dashboard)
        except Exception as err:
            self.logger.warning("Incident delivery will retry (%s)", type(err).__name__)
        try:
            await self._sync_identities(dashboard)
        except Exception as err:
            self.logger.warning("Device metadata will retry (%s)", type(err).__name__)
        if self._service_key and self._mapping:
            try:
                known={d.get('ip') for d in dashboard.get('devices',[])}
                readings=[r for r in rows(self._mapping,self.hass.states.get,int(time.time())) if r['ip'] in known]
                if readings:
                    await self.client.async_send_metrics(self._service_key,readings)
            except Exception as err:
                self.logger.warning("Service observations will retry (%s)",type(err).__name__)
        return {
            "status": dashboard.get("status", {}),
            "devices": dashboard.get("devices", []),
            "alerts": dashboard.get("alerts", []),
            "availability": dashboard.get("availability", {}),
            "rf_5ghz": dashboard.get("rf_5ghz", []),
        }
