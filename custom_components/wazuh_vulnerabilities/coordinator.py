"""DataUpdateCoordinator for the Wazuh Vulnerabilities integration."""
from __future__ import annotations

import logging
from datetime import timedelta

from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import WazuhIndexerClient, WazuhIndexerError
from .const import DEFAULT_HIGH_SEVERITY_ALERT_LEVEL

_LOGGER = logging.getLogger(__name__)


class WazuhDataUpdateCoordinator(DataUpdateCoordinator[dict]):
    """Coordinates periodic polling of the Wazuh indexer for all entities."""

    def __init__(
        self,
        hass: HomeAssistant,
        client: WazuhIndexerClient,
        scan_interval_minutes: int,
        high_severity_alert_level: int = DEFAULT_HIGH_SEVERITY_ALERT_LEVEL,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name="Wazuh Vulnerabilities",
            update_interval=timedelta(minutes=scan_interval_minutes),
        )
        self._client = client
        self._high_severity_alert_level = high_severity_alert_level

    async def _async_update_data(self) -> dict:
        try:
            vulnerabilities = await self._client.async_get_vulnerability_summary()
            alerts = await self._client.async_get_alert_summary(self._high_severity_alert_level)
        except WazuhIndexerError as err:
            raise UpdateFailed(f"Error communicating with Wazuh indexer: {err}") from err
        return {"vulnerabilities": vulnerabilities, "alerts": alerts}
