"""Sensor platform for the Wazuh Vulnerabilities integration."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorEntityDescription, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, SEVERITIES
from .coordinator import WazuhDataUpdateCoordinator

SEVERITY_ICONS = {
    "critical": "mdi:shield-alert",
    "high": "mdi:shield-alert-outline",
    "medium": "mdi:shield-half-full",
    "low": "mdi:shield-outline",
}


@dataclass(frozen=True, kw_only=True)
class WazuhSensorDescription(SensorEntityDescription):
    """Describes a global (not per-agent) Wazuh sensor."""

    value_fn: Callable[[dict[str, Any]], Any]


GLOBAL_SENSORS: tuple[WazuhSensorDescription, ...] = (
    WazuhSensorDescription(
        key="vulnerabilities_total",
        name="Vulnerabilities Total",
        icon="mdi:shield-bug",
        native_unit_of_measurement="vulnerabilities",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["vulnerabilities"]["global"]["total"],
    ),
    WazuhSensorDescription(
        key="vulnerabilities_critical",
        name="Vulnerabilities Critical",
        icon="mdi:shield-alert",
        native_unit_of_measurement="vulnerabilities",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["vulnerabilities"]["global"]["critical"],
    ),
    WazuhSensorDescription(
        key="vulnerabilities_high",
        name="Vulnerabilities High",
        icon="mdi:shield-alert-outline",
        native_unit_of_measurement="vulnerabilities",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["vulnerabilities"]["global"]["high"],
    ),
    WazuhSensorDescription(
        key="vulnerabilities_medium",
        name="Vulnerabilities Medium",
        icon="mdi:shield-half-full",
        native_unit_of_measurement="vulnerabilities",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["vulnerabilities"]["global"]["medium"],
    ),
    WazuhSensorDescription(
        key="vulnerabilities_low",
        name="Vulnerabilities Low",
        icon="mdi:shield-outline",
        native_unit_of_measurement="vulnerabilities",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["vulnerabilities"]["global"]["low"],
    ),
    WazuhSensorDescription(
        key="alerts_24h",
        name="Alerts (24h)",
        icon="mdi:bell-ring",
        native_unit_of_measurement="alerts",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["alerts"]["total_24h"],
    ),
    WazuhSensorDescription(
        key="alerts_high_severity_24h",
        name="High Severity Alerts (24h)",
        icon="mdi:bell-alert",
        native_unit_of_measurement="alerts",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: data["alerts"]["high_severity_24h"],
    ),
)


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator: WazuhDataUpdateCoordinator = hass.data[DOMAIN][entry.entry_id]

    async_add_entities(
        WazuhGlobalSensor(coordinator, entry, description) for description in GLOBAL_SENSORS
    )
    async_add_entities(
        [
            WazuhTopVulnerabilitiesSensor(coordinator, entry),
            WazuhAgentsNotReportingSensor(coordinator, entry),
        ]
    )

    known_agents: set[str] = set()

    @callback
    def _add_new_agent_sensors() -> None:
        current_agents = set(coordinator.data["vulnerabilities"]["by_agent"])
        new_agents = current_agents - known_agents
        if not new_agents:
            return
        known_agents.update(new_agents)
        new_entities: list[SensorEntity] = []
        for agent_name in new_agents:
            new_entities.append(WazuhAgentVulnerabilitySensor(coordinator, entry, agent_name))
            new_entities.extend(
                WazuhAgentSeveritySensor(coordinator, entry, agent_name, severity)
                for severity in SEVERITIES
            )
        async_add_entities(new_entities)

    entry.async_on_unload(coordinator.async_add_listener(_add_new_agent_sensors))
    _add_new_agent_sensors()


def _hub_device_info(entry: ConfigEntry) -> dict[str, Any]:
    return {
        "identifiers": {(DOMAIN, entry.entry_id)},
        "name": "Wazuh",
        "manufacturer": "Wazuh",
        "entry_type": "service",
    }


def _agent_device_info(entry: ConfigEntry, agent_name: str) -> dict[str, Any]:
    return {
        "identifiers": {(DOMAIN, f"{entry.entry_id}_agent_{agent_name}")},
        "name": agent_name,
        "manufacturer": "Wazuh",
        "model": "Agent",
        "via_device": (DOMAIN, entry.entry_id),
    }


class WazuhGlobalSensor(CoordinatorEntity[WazuhDataUpdateCoordinator], SensorEntity):
    """A global (not per-agent) Wazuh metric, driven by a WazuhSensorDescription."""

    entity_description: WazuhSensorDescription
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: WazuhDataUpdateCoordinator,
        entry: ConfigEntry,
        description: WazuhSensorDescription,
    ) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"
        self._attr_device_info = _hub_device_info(entry)

    @property
    def native_value(self) -> Any:
        return self.entity_description.value_fn(self.coordinator.data)


class WazuhTopVulnerabilitiesSensor(CoordinatorEntity[WazuhDataUpdateCoordinator], SensorEntity):
    """The highest-severity critical/high vulnerabilities across all agents.

    The state is just a count; the actual findings (CVE id, CVSS score, affected
    package, agent) live in `extra_state_attributes` since there's no single native
    HA entity type for a list of structured records.
    """

    _attr_has_entity_name = True
    _attr_name = "Top Critical Vulnerabilities"
    _attr_icon = "mdi:alert-decagram"
    _attr_native_unit_of_measurement = "vulnerabilities"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: WazuhDataUpdateCoordinator, entry: ConfigEntry) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry.entry_id}_top_vulnerabilities"
        self._attr_device_info = _hub_device_info(entry)

    @property
    def native_value(self) -> int:
        return len(self.coordinator.data["top_vulnerabilities"])

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"vulnerabilities": self.coordinator.data["top_vulnerabilities"]}


class WazuhAgentsNotReportingSensor(CoordinatorEntity[WazuhDataUpdateCoordinator], SensorEntity):
    """Agents seen sending alerts but with no vulnerability-scan data.

    Surfaces a monitoring blind spot: an agent can be connected and actively alerting
    without the vulnerability detector module ever producing a document for it (for
    example, a host whose OS/package manager isn't one Wazuh's vulnerability detector
    can inventory).
    """

    _attr_has_entity_name = True
    _attr_name = "Agents Not Reporting Vulnerabilities"
    _attr_icon = "mdi:shield-off-outline"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: WazuhDataUpdateCoordinator, entry: ConfigEntry) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry.entry_id}_agents_not_reporting"
        self._attr_device_info = _hub_device_info(entry)

    @property
    def native_value(self) -> int:
        return len(self.coordinator.data["agents_not_reporting"])

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"agents": self.coordinator.data["agents_not_reporting"]}


class WazuhAgentVulnerabilitySensor(CoordinatorEntity[WazuhDataUpdateCoordinator], SensorEntity):
    """Total vulnerability count for a single Wazuh agent, with a severity breakdown.

    Created dynamically as new agents show up in the Wazuh data - no manual
    per-agent configuration needed.
    """

    _attr_has_entity_name = True
    _attr_icon = "mdi:laptop-account"
    _attr_native_unit_of_measurement = "vulnerabilities"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(
        self, coordinator: WazuhDataUpdateCoordinator, entry: ConfigEntry, agent_name: str
    ) -> None:
        super().__init__(coordinator)
        self._agent_name = agent_name
        self._attr_name = "Total"
        self._attr_unique_id = f"{entry.entry_id}_agent_{agent_name}"
        self._attr_device_info = _agent_device_info(entry, agent_name)

    @property
    def _agent_data(self) -> dict[str, int]:
        return self.coordinator.data["vulnerabilities"]["by_agent"].get(self._agent_name, {})

    @property
    def available(self) -> bool:
        return (
            super().available
            and self._agent_name in self.coordinator.data["vulnerabilities"]["by_agent"]
        )

    @property
    def native_value(self) -> int:
        return self._agent_data.get("total", 0)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        data = self._agent_data
        return {
            "agent_id": data.get("agent_id"),
            "status": data.get("status"),
            "critical": data.get("critical", 0),
            "high": data.get("high", 0),
            "medium": data.get("medium", 0),
            "low": data.get("low", 0),
        }


class WazuhAgentSeveritySensor(CoordinatorEntity[WazuhDataUpdateCoordinator], SensorEntity):
    """Vulnerability count for one severity level, for a single Wazuh agent.

    Grouped under that agent's device alongside its Total sensor, so dashboard
    tooling (e.g. auto-entities, device cards) can address a single agent's
    full severity breakdown as real entities rather than attributes.
    """

    _attr_has_entity_name = True
    _attr_native_unit_of_measurement = "vulnerabilities"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(
        self,
        coordinator: WazuhDataUpdateCoordinator,
        entry: ConfigEntry,
        agent_name: str,
        severity: str,
    ) -> None:
        super().__init__(coordinator)
        self._agent_name = agent_name
        self._severity = severity
        self._attr_name = severity.capitalize()
        self._attr_icon = SEVERITY_ICONS[severity]
        self._attr_unique_id = f"{entry.entry_id}_agent_{agent_name}_{severity}"
        self._attr_device_info = _agent_device_info(entry, agent_name)

    @property
    def _agent_data(self) -> dict[str, int]:
        return self.coordinator.data["vulnerabilities"]["by_agent"].get(self._agent_name, {})

    @property
    def available(self) -> bool:
        return (
            super().available
            and self._agent_name in self.coordinator.data["vulnerabilities"]["by_agent"]
        )

    @property
    def native_value(self) -> int:
        return self._agent_data.get(self._severity, 0)
