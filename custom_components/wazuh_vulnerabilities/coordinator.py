"""DataUpdateCoordinator for the Wazuh Vulnerabilities integration."""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import WazuhIndexerClient, WazuhIndexerError, WazuhManagerClient, WazuhManagerError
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
        manager_client: WazuhManagerClient | None = None,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name="Wazuh Vulnerabilities",
            update_interval=timedelta(minutes=scan_interval_minutes),
        )
        self._client = client
        self._high_severity_alert_level = high_severity_alert_level
        self._manager_client = manager_client

    async def _async_update_data(self) -> dict:
        try:
            vulnerabilities = await self._client.async_get_vulnerability_summary()
            alerts = await self._client.async_get_alert_summary(self._high_severity_alert_level)
            top_vulnerabilities = await self._client.async_get_top_vulnerabilities()
            known_agents = await self._client.async_get_known_agent_names()
        except WazuhIndexerError as err:
            raise UpdateFailed(f"Error communicating with Wazuh indexer: {err}") from err

        # Computed before by_agent gets padded out below, so this keeps its original,
        # narrower meaning: agents alerting in the last 30 days with NO vulnerability-
        # scan document at all (a monitoring blind spot), not just "zero open findings".
        agents_not_reporting = sorted(known_agents - set(vulnerabilities["by_agent"]))

        # Optional: only populated when the user has supplied Manager API credentials
        # (see const.py). A failure here degrades to "no status this cycle" rather than
        # failing the whole update - the indexer data this integration depends on by
        # default is unaffected either way.
        statuses: dict[str, dict[str, Any]] = {}
        if self._manager_client is not None:
            try:
                statuses = await self._manager_client.async_get_agent_statuses()
            except WazuhManagerError as err:
                _LOGGER.warning("Could not fetch agent status from the Wazuh Manager API: %s", err)

        # A clean (or brand-new) agent has no vulnerability-scan document, so without
        # this it would have no sensor at all and look indistinguishable from one
        # that's gone quiet. Give every agent we have ANY signal for - scanned,
        # alerting in the last 30 days, or known to the Manager - a real zero-count
        # entry so its Total sensor shows "0 findings" plus status instead of nothing.
        for name in known_agents | set(statuses):
            vulnerabilities["by_agent"].setdefault(
                name, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
            )
        for name, counts in vulnerabilities["by_agent"].items():
            info = statuses.get(name)
            if info:
                counts["status"] = info["status"]
                if not counts.get("agent_id"):
                    counts["agent_id"] = info.get("id")

        return {
            "vulnerabilities": vulnerabilities,
            "alerts": alerts,
            "top_vulnerabilities": top_vulnerabilities,
            "agents_not_reporting": agents_not_reporting,
        }
