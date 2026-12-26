from __future__ import annotations

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.const import CONF_URL
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import HomeiiApiClient, HomeiiApiClientError
from .telemetry import parse
from . import rf_notify
from .const import CONF_DEVICE_ENTITIES, CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL, DEFAULT_URL, DOMAIN


class HomeiiNetworkMonitorConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 3

    def __init__(self) -> None:
        self._pending_data = None
        self._pending_dashboard = None

    @staticmethod
    def _schema(default_url: str, default_interval: int, token: str = '', previous=None) -> vol.Schema:
        previous=previous or {}
        return vol.Schema(
            {
                vol.Required(CONF_URL, default=default_url): str,
                vol.Optional('access_token', default=token): selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)),
                vol.Optional('rf_mobile',default=previous.get('rf_mobile','')): str,
                vol.Optional('rf_summary_at',default=previous.get('rf_summary_at','')): str,
                vol.Optional('extended_identity',default=previous.get('extended_identity',False)): bool,
                vol.Optional('service_key',default=previous.get('service_key','')): selector.TextSelector(
                    selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)),
                vol.Optional('service_entities',default=previous.get('service_entities','')): selector.TextSelector(
                    selector.TextSelectorConfig(multiline=True)),
                vol.Required(
                    CONF_SCAN_INTERVAL,
                    default=default_interval,
                ): vol.All(vol.Coerce(int), vol.Range(min=5, max=300)),
            }
        )

    async def _validate(self, user_input):
        try:
            mapping=parse(user_input.get('service_entities',''))
            key=user_input.get('service_key','')
            if bool(mapping)!=bool(key) or (key and not key.startswith('hm.')):
                raise ValueError
        except ValueError as err:
            raise HomeiiApiClientError('invalid_service_mapping') from err
        client = HomeiiApiClient(
            user_input[CONF_URL],
            async_get_clientsession(self.hass),
            user_input.get('access_token', ''),
        )
        dashboard = await client.async_fetch_dashboard()
        try:
            service, _ = rf_notify.settings(user_input, self.hass.config.time_zone)
            if service and ('rf_5ghz' not in dashboard or not self.hass.services.has_service('notify', service)):
                raise ValueError
        except ValueError as err:
            raise HomeiiApiClientError('invalid_radio') from err
        if mapping:
            known = {d.get('ip') for d in dashboard.get('devices', [])}
            fields = dashboard.get('service_fields', [])
            if any(ip not in known or metric not in fields for ip, metric in mapping):
                raise HomeiiApiClientError('invalid_service_mapping')
        return dashboard

    async def async_step_user(self, user_input=None):
        errors = {}

        if user_input is not None:
            try:
                dashboard = await self._validate(user_input)
            except HomeiiApiClientError as err:
                errors["base"] = str(err) if str(err) in ("invalid_service_mapping","invalid_radio") else "cannot_connect"
            else:
                await self.async_set_unique_id(DOMAIN)
                self._abort_if_unique_id_configured()
                self._pending_data = {
                    CONF_URL: user_input[CONF_URL].rstrip("/"),
                    'access_token': user_input.get('access_token', ''),
                    'rf_mobile':user_input.get('rf_mobile',''),
                    'rf_summary_at':user_input.get('rf_summary_at',''),
                    'extended_identity':user_input.get('extended_identity',False),
                    'service_key':user_input.get('service_key',''),
                    'service_entities':user_input.get('service_entities',''),
                    CONF_SCAN_INTERVAL: user_input[CONF_SCAN_INTERVAL],
                }
                self._pending_dashboard = dashboard
                return await self.async_step_devices()

        schema = self._schema(DEFAULT_URL, DEFAULT_SCAN_INTERVAL)
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_devices(self, user_input=None):
        if self._pending_data is None or self._pending_dashboard is None:
            return await self.async_step_user()
        devices = self._pending_dashboard.get("devices", [])
        choices = {
            str(device.get('device_id') or device.get("ip")): (
                f"{device.get('display_name') or device.get('name') or device.get('hostname') or device.get('ip')}"
                f" ({device.get('ip')})"
            )
            for device in devices
            if device.get("ip")
        }
        if user_input is not None:
            selected = list(user_input.get(CONF_DEVICE_ENTITIES, []))
            status = self._pending_dashboard.get("status", {})
            return self.async_create_entry(
                title=f"HOMEII NETWORK MONITOR PRO {status.get('version', '')}".strip(),
                data={**self._pending_data, CONF_DEVICE_ENTITIES: selected},
            )
        return self.async_show_form(
            step_id="devices",
            data_schema=vol.Schema(
                {vol.Optional(CONF_DEVICE_ENTITIES, default=[]): cv.multi_select(choices)}
            ),
        )

    async def async_step_reconfigure(self, user_input=None):
        entry = self._get_reconfigure_entry()
        errors = {}
        if user_input is not None:
            try:
                await self._validate(user_input)
            except HomeiiApiClientError as err:
                errors["base"] = str(err) if str(err) in ("invalid_service_mapping","invalid_radio") else "cannot_connect"
            else:
                return self.async_update_reload_and_abort(
                    entry,
                    data_updates={
                        CONF_URL: user_input[CONF_URL].rstrip("/"),
                        'access_token': user_input.get('access_token', ''),
                        'rf_mobile':user_input.get('rf_mobile',''),
                        'rf_summary_at':user_input.get('rf_summary_at',''),
                        'extended_identity':user_input.get('extended_identity',False),
                        'service_key':user_input.get('service_key',''),
                        'service_entities':user_input.get('service_entities',''),
                        CONF_SCAN_INTERVAL: user_input[CONF_SCAN_INTERVAL],
                    },
                )
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self._schema(
                entry.data.get(CONF_URL, DEFAULT_URL),
                int(entry.data.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)),
                entry.data.get('access_token', ''),
                entry.data,
            ),
            errors=errors,
        )
