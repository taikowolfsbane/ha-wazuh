"""Constants for the Wazuh Vulnerabilities integration."""

DOMAIN = "wazuh_vulnerabilities"

CONF_VULN_INDEX_PATTERN = "vuln_index_pattern"
CONF_ALERTS_INDEX_PATTERN = "alerts_index_pattern"
CONF_HIGH_SEVERITY_ALERT_LEVEL = "high_severity_alert_level"
CONF_SCAN_INTERVAL_MINUTES = "scan_interval_minutes"

# Optional: the Wazuh Manager REST API (not the indexer) is the only source for an
# agent's live connection status. Left blank, the integration works exactly as before;
# filling these in (via the options flow, after setup) additionally pulls each agent's
# status every refresh. Separate credentials because the Manager API authenticates via
# a JWT token exchange, not the indexer's per-request Basic Auth - see api.py.
CONF_MANAGER_URL = "manager_url"
CONF_MANAGER_USERNAME = "manager_username"
CONF_MANAGER_PASSWORD = "manager_password"

DEFAULT_VULN_INDEX_PATTERN = "wazuh-states-vulnerabilities-*"
DEFAULT_ALERTS_INDEX_PATTERN = "wazuh-alerts-4.x-*"
DEFAULT_HIGH_SEVERITY_ALERT_LEVEL = 12
DEFAULT_SCAN_INTERVAL_MINUTES = 60

SEVERITIES = ("critical", "high", "medium", "low")
