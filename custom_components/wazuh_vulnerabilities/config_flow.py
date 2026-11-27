"""Config flow for the Wazuh Vulnerabilities integration."""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME, CONF_VERIFY_SSL
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import WazuhIndexerClient, WazuhIndexerError
from .const import (
    CONF_ALERTS_INDEX_PATTERN,
    CONF_HIGH_SEVERITY_ALERT_LEVEL,
    CONF_MANAGER_PASSWORD,
    CONF_MANAGER_URL,
    CONF_MANAGER_USERNAME,
    CONF_SCAN_INTERVAL_MINUTES,
    CONF_VULN_INDEX_PATTERN,
    DEFAULT_ALERTS_INDEX_PATTERN,
    DEFAULT_HIGH_SEVERITY_ALERT_LEVEL,
    DEFAULT_SCAN_INTERVAL_MINUTES,
    DEFAULT_VULN_INDEX_PATTERN,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

STEP_USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_URL, default="https://localhost:9200"): str,
        vol.Required(CONF_USERNAME, default="admin"): str,
        vol.Required(CONF_PASSWORD): str,
        vol.Optional(CONF_VERIFY_SSL, default=False): bool,
    }
)


async def _async_validate_connection(hass, data: dict[str, Any]) -> None:
    """Raise WazuhIndexerError if we can't actually reach and query the indexer."""
    verify_ssl = data.get(CONF_VERIFY_SSL, False)
    session = async_get_clientsession(hass, verify_ssl=verify_ssl)
    client = WazuhIndexerClient(
        session=session,
        base_url=data[CONF_URL],
        username=data[CONF_USERNAME],
        password=data[CONF_PASSWORD],
        verify_ssl=verify_ssl,
    )
    await client.async_get_vulnerability_summary()


class WazuhVulnerabilitiesConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Wazuh Vulnerabilities."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                await _async_validate_connection(self.hass, user_input)
            except WazuhIndexerError:
                errors["base"] = "cannot_connect"
            except Exception:  # noqa: BLE001 - surface anything unexpected as a generic error
                _LOGGER.exception("Unexpected error validating Wazuh indexer connection")
                errors["base"] = "unknown"
            else:
                await self.async_set_unique_id(user_input[CONF_URL])
                self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title=f"Wazuh ({user_input[CONF_URL]})", data=user_input
                )

        return self.async_show_form(step_id="user", data_schema=STEP_USER_SCHEMA, errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: config_entries.ConfigEntry):
        return WazuhVulnerabilitiesOptionsFlow(config_entry)


class WazuhVulnerabilitiesOptionsFlow(config_entries.OptionsFlow):
    """Lets the user change scan interval, alert threshold, and index patterns after setup."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        self._config_entry = config_entry

    async def async_step_init(self, user_input: dict[str, Any] | None = None):
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)

        options = self._config_entry.options
        schema = vol.Schema(
            {
                vol.Optional(
                    CONF_SCAN_INTERVAL_MINUTES,
                    default=options.get(CONF_SCAN_INTERVAL_MINUTES, DEFAULT_SCAN_INTERVAL_MINUTES),
                ): vol.All(vol.Coerce(int), vol.Range(min=1)),
                vol.Optional(
                    CONF_HIGH_SEVERITY_ALERT_LEVEL,
                    default=options.get(
                        CONF_HIGH_SEVERITY_ALERT_LEVEL, DEFAULT_HIGH_SEVERITY_ALERT_LEVEL
                    ),
                ): vol.All(vol.Coerce(int), vol.Range(min=0, max=16)),
                vol.Optional(
                    CONF_VULN_INDEX_PATTERN,
                    default=options.get(CONF_VULN_INDEX_PATTERN, DEFAULT_VULN_INDEX_PATTERN),
                ): str,
                vol.Optional(
                    CONF_ALERTS_INDEX_PATTERN,
                    default=options.get(CONF_ALERTS_INDEX_PATTERN, DEFAULT_ALERTS_INDEX_PATTERN),
                ): str,
                # Optional, and left blank by default: enables live agent status (the
                # indexer alone can't provide it) via the separately-authenticated
                # Wazuh Manager API. See const.py for why this needs its own credentials.
                vol.Optional(
                    CONF_MANAGER_URL, default=options.get(CONF_MANAGER_URL, "")
                ): str,
                vol.Optional(
                    CONF_MANAGER_USERNAME, default=options.get(CONF_MANAGER_USERNAME, "")
                ): str,
                vol.Optional(
                    CONF_MANAGER_PASSWORD, default=options.get(CONF_MANAGER_PASSWORD, "")
                ): str,
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
