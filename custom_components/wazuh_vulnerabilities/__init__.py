"""The Wazuh Vulnerabilities integration."""
from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME, CONF_VERIFY_SSL, Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import WazuhIndexerClient, WazuhManagerClient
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
from .coordinator import WazuhDataUpdateCoordinator

PLATFORMS: list[Platform] = [Platform.SENSOR, Platform.BUTTON]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Wazuh Vulnerabilities from a config entry."""
    verify_ssl = entry.data.get(CONF_VERIFY_SSL, False)
    session = async_get_clientsession(hass, verify_ssl=verify_ssl)

    client = WazuhIndexerClient(
        session=session,
        base_url=entry.data[CONF_URL],
        username=entry.data[CONF_USERNAME],
        password=entry.data[CONF_PASSWORD],
        verify_ssl=verify_ssl,
        vuln_index_pattern=entry.options.get(CONF_VULN_INDEX_PATTERN, DEFAULT_VULN_INDEX_PATTERN),
        alerts_index_pattern=entry.options.get(
            CONF_ALERTS_INDEX_PATTERN, DEFAULT_ALERTS_INDEX_PATTERN
        ),
    )

    manager_url = entry.options.get(CONF_MANAGER_URL)
    manager_username = entry.options.get(CONF_MANAGER_USERNAME)
    manager_password = entry.options.get(CONF_MANAGER_PASSWORD)
    manager_client = None
    if manager_url and manager_username and manager_password:
        manager_client = WazuhManagerClient(
            session=session,
            base_url=manager_url,
            username=manager_username,
            password=manager_password,
            verify_ssl=verify_ssl,
        )

    coordinator = WazuhDataUpdateCoordinator(
        hass,
        client,
        scan_interval_minutes=entry.options.get(
            CONF_SCAN_INTERVAL_MINUTES, DEFAULT_SCAN_INTERVAL_MINUTES
        ),
        high_severity_alert_level=entry.options.get(
            CONF_HIGH_SEVERITY_ALERT_LEVEL, DEFAULT_HIGH_SEVERITY_ALERT_LEVEL
        ),
        manager_client=manager_client,
    )
    await coordinator.async_config_entry_first_refresh()

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator

    entry.async_on_unload(entry.add_update_listener(_async_update_listener))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def _async_update_listener(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload the entry when its options change (e.g. a new scan interval)."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        hass.data[DOMAIN].pop(entry.entry_id)
    return unloaded
