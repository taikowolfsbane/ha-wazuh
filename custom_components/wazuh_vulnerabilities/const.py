"""Constants for the Wazuh Vulnerabilities integration."""

DOMAIN = "wazuh_vulnerabilities"

CONF_VULN_INDEX_PATTERN = "vuln_index_pattern"
CONF_ALERTS_INDEX_PATTERN = "alerts_index_pattern"
CONF_HIGH_SEVERITY_ALERT_LEVEL = "high_severity_alert_level"
CONF_SCAN_INTERVAL_MINUTES = "scan_interval_minutes"

DEFAULT_VULN_INDEX_PATTERN = "wazuh-states-vulnerabilities-*"
DEFAULT_ALERTS_INDEX_PATTERN = "wazuh-alerts-4.x-*"
DEFAULT_HIGH_SEVERITY_ALERT_LEVEL = 12
DEFAULT_SCAN_INTERVAL_MINUTES = 60

SEVERITIES = ("critical", "high", "medium", "low")
