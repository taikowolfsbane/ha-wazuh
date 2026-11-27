# Wazuh Vulnerabilities for Home Assistant

A Home Assistant custom integration that gives you visibility into [Wazuh](https://wazuh.com/)
vulnerability scan results and recent security alerts, right inside Home Assistant — no
separate bridge service, no middleware. It talks directly to your Wazuh **indexer**
(OpenSearch) over HTTPS.

## Features

- Global vulnerability counts by severity: **Critical / High / Medium / Low / Total**
- Vulnerability counts **per agent**, created automatically — add or remove an agent in
  Wazuh and the corresponding sensor appears or goes unavailable on its own, no config
  changes needed
- Security alert counts over the last 24 hours, plus a configurable "high severity"
  threshold count
- A **Refresh Now** button entity to force an immediate update on demand, independent of
  the scan interval
- Scan interval, high-severity alert threshold, and index patterns are all adjustable
  from the UI after setup (no YAML editing)

## Requirements

- A running Wazuh deployment (manager + indexer), **version 4.8 or later** — this
  integration reads vulnerability data from the indexer's `wazuh-states-vulnerabilities-*`
  indices, which is where Wazuh moved this data starting in 4.8. It will not work against
  older Wazuh versions that still use the legacy manager-API vulnerability endpoint.
- Network access from your Home Assistant instance to the Wazuh indexer, typically on
  port `9200`.
- Indexer credentials with read access to the relevant indices (the built-in `admin`
  account works; a dedicated read-only indexer role is better practice if you want to
  scope this down further).

This integration talks **only** to the indexer — it does not use the Wazuh manager API,
and it does not need (or ask for) your Wazuh dashboard login.

## Installation

### Via HACS (recommended)

1. In HACS, go to **Integrations → ⋮ → Custom repositories**.
2. Add this repository's URL, category **Integration**.
3. Search for "Wazuh Vulnerabilities" in HACS and install it.
4. Restart Home Assistant.

### Manual install

1. Copy the `custom_components/wazuh_vulnerabilities` folder from this repository into
   your Home Assistant `config/custom_components/` directory, so you end up with
   `config/custom_components/wazuh_vulnerabilities/`.
2. Restart Home Assistant.

## Configuration

All configuration happens through the UI — no YAML required.

1. Go to **Settings → Devices & Services → Add Integration**.
2. Search for **Wazuh Vulnerabilities**.
3. Enter:
   - **Indexer URL** — e.g. `https://192.168.1.10:9200` (your Wazuh indexer's address and
     port, not the dashboard)
   - **Username** / **Password** — your indexer credentials
   - **Verify SSL certificate** — leave this **off** if your indexer uses the default
     self-signed certificate Wazuh generates (the common case for a standard Wazuh
     docker/single-node deployment)
4. Submit. The integration will test the connection before completing setup, and will
   show an error if it can't reach or authenticate to the indexer.

### Options (adjustable any time after setup)

From **Settings → Devices & Services → Wazuh Vulnerabilities → Configure**:

| Option | Default | Description |
|---|---|---|
| Scan interval (minutes) | 60 | How often to poll the indexer. This data doesn't change continuously — hourly is reasonable for most setups; lower it if you want fresher data, at the cost of more frequent queries. |
| High severity alert level | 12 | Alerts with `rule.level` at or above this value count toward the "high severity" sensor. 12 matches Wazuh's own common default alerting threshold. |
| Vulnerability index pattern | `wazuh-states-vulnerabilities-*` | Change only if your deployment uses a non-default index naming scheme. |
| Alerts index pattern | `wazuh-alerts-4.x-*` | Change only if your deployment uses a non-default index naming scheme. |
| Manager URL / username / password | *(blank)* | Optional - see [Live agent status](#optional-live-agent-status-via-the-wazuh-manager-api) below. Leave all three blank (the default) and nothing changes; every entity above works exactly the same either way. |

### Optional: live agent status via the Wazuh Manager API

The indexer alone can't tell you whether an agent is currently connected - that's
live state the Wazuh Manager keeps, not something stamped onto indexed documents.
If you want each agent's `status` (`active` / `disconnected` / `never_connected` /
`pending`, matching the Agents page in the Wazuh dashboard), fill in the three
**Manager** options above:

- **Manager URL** - the Wazuh Manager API, not the indexer (commonly
  `https://<manager-host>:55000`; a standard Wazuh docker/single-node deployment
  exposes this on the manager container, often a different host and always a
  different port from the indexer)
- **Manager username** / **Manager password** - Manager API credentials (not
  necessarily the same as your indexer login - check your deployment)

This talks to a second API with its own authentication (a JWT token exchange, vs.
the indexer's per-request Basic Auth), which is why it needs its own credentials
rather than reusing the ones from setup. If these are left blank, or the Manager
API can't be reached, the integration simply doesn't add a `status` attribute -
nothing else is affected, and this is never required to use the integration.

## Entities created

- `sensor.vulnerabilities_total`
- `sensor.vulnerabilities_critical`
- `sensor.vulnerabilities_high`
- `sensor.vulnerabilities_medium`
- `sensor.vulnerabilities_low`
- `sensor.alerts_24h`
- `sensor.alerts_high_severity_24h`
- `sensor.vulnerabilities_<agent name>` — one per agent, created for any agent
  that has vulnerability-scan data, has sent a Wazuh alert in the last 30 days,
  or (if the optional Manager API options are configured) is simply known to
  the Manager - so a clean or brand-new agent still gets its own Total sensor
  showing 0 findings instead of no sensor at all. Has a critical/high/medium/low
  breakdown available both as entity attributes and as four separate per-agent
  sensors (below), plus an `agent_id` attribute (the Wazuh agent ID, e.g. `001`)
  and, only if the Manager API options are configured, a `status` attribute
  (`active` / `disconnected` / `never_connected` / `pending`)
- `sensor.<agent name>_critical` / `_high` / `_medium` / `_low` — one set per
  agent, grouped under that agent's own device so dashboard tooling (e.g.
  HACS's `auto-entities`) can target a single agent's full severity breakdown
  as real entities
- `sensor.top_critical_vulnerabilities` — count of the highest-severity
  critical/high findings across all agents; the findings themselves (CVE id,
  CVSS score, affected package, agent) are in the `vulnerabilities` attribute
  as a list, since there's no single native entity type for structured records
- `sensor.agents_not_reporting_vulnerabilities` — count of agents seen sending
  Wazuh alerts in the last 30 days with no vulnerability-scan data at all; the
  `agents` attribute lists them by name. This surfaces a monitoring blind spot
  distinct from "0 findings": an agent can be connected and alerting without
  its vulnerability detector module ever producing a document (for example, a
  host whose OS/package manager isn't one Wazuh's vulnerability detector can
  inventory) - it still gets its own Total sensor (above), just permanently at
  0, so this sensor is what tells you *why* it's always 0
- `button.refresh_now` — forces an immediate refresh of all the above

## Why no bridge service?

An earlier design for this used a small separate web service as a bridge between Wazuh
and Home Assistant. It turned out to be unnecessary: the Wazuh **indexer** accepts plain
HTTP Basic Auth on every request, which Home Assistant's own polling model handles
natively. The Wazuh **manager** API requires a short-lived JWT token exchange that
doesn't fit a simple polling integration, so this integration deliberately avoids it and
reads everything it needs from the indexer instead.

## License

MIT — see [LICENSE](LICENSE).
