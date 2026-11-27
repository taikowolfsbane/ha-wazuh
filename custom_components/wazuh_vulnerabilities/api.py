"""Thin async client for the handful of Wazuh indexer queries this integration needs.

This talks directly to the Wazuh indexer (OpenSearch) REST API, which accepts plain
HTTP Basic Auth on every request. It does not use the Wazuh manager API, which requires
a separate JWT token exchange that doesn't fit this integration's polling model.
"""
from __future__ import annotations

import logging
from typing import Any

import aiohttp

from .const import DEFAULT_ALERTS_INDEX_PATTERN, DEFAULT_VULN_INDEX_PATTERN

_LOGGER = logging.getLogger(__name__)

_REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=20)


class WazuhIndexerError(Exception):
    """Raised when a query to the Wazuh indexer fails."""


class WazuhIndexerClient:
    """Queries the Wazuh indexer for vulnerability and alert summaries."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        base_url: str,
        username: str,
        password: str,
        verify_ssl: bool = True,
        vuln_index_pattern: str = DEFAULT_VULN_INDEX_PATTERN,
        alerts_index_pattern: str = DEFAULT_ALERTS_INDEX_PATTERN,
    ) -> None:
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._auth = aiohttp.BasicAuth(username, password)
        self._ssl: bool | None = None if verify_ssl else False
        self._vuln_index_pattern = vuln_index_pattern
        self._alerts_index_pattern = alerts_index_pattern

    async def _search(self, index_pattern: str, body: dict[str, Any]) -> dict[str, Any]:
        url = f"{self._base_url}/{index_pattern}/_search"
        try:
            async with self._session.post(
                url, json=body, auth=self._auth, ssl=self._ssl, timeout=_REQUEST_TIMEOUT
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise WazuhIndexerError(f"HTTP {resp.status} from {url}: {text[:200]}")
                return await resp.json()
        except aiohttp.ClientError as err:
            raise WazuhIndexerError(f"Error querying {url}: {err}") from err

    async def async_get_vulnerability_summary(self) -> dict[str, Any]:
        """Return global vulnerability counts by severity, plus a per-agent breakdown."""
        body = {
            "size": 0,
            "aggs": {
                "by_severity": {"terms": {"field": "vulnerability.severity", "size": 10}},
                "by_agent": {
                    "terms": {"field": "agent.name", "size": 100},
                    "aggs": {
                        "by_severity": {"terms": {"field": "vulnerability.severity", "size": 10}},
                        "agent_id": {"terms": {"field": "agent.id", "size": 1}},
                    },
                },
            },
        }
        result = await self._search(self._vuln_index_pattern, body)
        aggs = result.get("aggregations", {})
        total = result.get("hits", {}).get("total", {}).get("value", 0)

        global_counts = _severity_counts(aggs.get("by_severity", {}).get("buckets", []))
        global_counts["total"] = total

        per_agent: dict[str, dict[str, Any]] = {}
        for bucket in aggs.get("by_agent", {}).get("buckets", []):
            counts: dict[str, Any] = _severity_counts(bucket.get("by_severity", {}).get("buckets", []))
            counts["total"] = bucket["doc_count"]
            agent_id_buckets = bucket.get("agent_id", {}).get("buckets", [])
            counts["agent_id"] = agent_id_buckets[0]["key"] if agent_id_buckets else None
            per_agent[bucket["key"]] = counts

        return {"global": global_counts, "by_agent": per_agent}

    async def async_get_top_vulnerabilities(self, limit: int = 15) -> list[dict[str, Any]]:
        """Return every critical vulnerability, then the highest-scored high ones.

        Severity values are matched case-insensitively since the field's exact casing
        ("High" vs "high") depends on how the Wazuh vulnerability scanner wrote it (see
        `_severity_counts`). Sorting happens client-side rather than via an OpenSearch
        `sort` clause, since this integration doesn't assume `score.base` is mapped as a
        number on every Wazuh deployment. Critical findings are sorted ahead of high ones
        regardless of CVSS score, since a lower-scored critical still matters more than a
        higher-scored high; `size` is large enough to pull in every critical/high match
        so none are dropped before that ordering is applied.
        """
        body = {
            "size": 200,
            "query": {
                "terms": {
                    "vulnerability.severity": ["critical", "Critical", "CRITICAL", "high", "High", "HIGH"]
                }
            },
            "_source": [
                "vulnerability.id",
                "vulnerability.severity",
                "vulnerability.score.base",
                "vulnerability.reference",
                "package.name",
                "package.version",
                "agent.name",
            ],
        }
        result = await self._search(self._vuln_index_pattern, body)
        hits = result.get("hits", {}).get("hits", [])

        findings = []
        for hit in hits:
            source = hit.get("_source", {})
            vulnerability = source.get("vulnerability", {})
            package = source.get("package", {})
            findings.append(
                {
                    "cve": vulnerability.get("id"),
                    "severity": (vulnerability.get("severity") or "").lower(),
                    "cvss_score": vulnerability.get("score", {}).get("base"),
                    "reference": vulnerability.get("reference"),
                    "package": package.get("name"),
                    "package_version": package.get("version"),
                    "agent": source.get("agent", {}).get("name"),
                }
            )

        findings.sort(
            key=lambda f: (
                0 if f["severity"] == "critical" else 1,
                -(f["cvss_score"] if f["cvss_score"] is not None else -1),
            )
        )
        return findings[:limit]

    async def async_get_known_agent_names(self, lookback: str = "now-30d") -> set[str]:
        """Return every agent name seen in the alerts index within the lookback window.

        This is a broader set than `async_get_vulnerability_summary`'s `by_agent` keys,
        since an agent can send alerts (be actively monitored) without ever producing a
        vulnerability-scan document. Diffing the two surfaces agents that are connected
        but not reporting vulnerability data.
        """
        body = {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": lookback}}},
            "aggs": {"agents": {"terms": {"field": "agent.name", "size": 1000}}},
        }
        result = await self._search(self._alerts_index_pattern, body)
        buckets = result.get("aggregations", {}).get("agents", {}).get("buckets", [])
        return {bucket["key"] for bucket in buckets}

    async def async_get_alert_summary(self, high_severity_level: int) -> dict[str, Any]:
        """Return alert counts over the last 24 hours, plus a high/critical-severity count."""
        body = {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
            "aggs": {
                "max_level": {"max": {"field": "rule.level"}},
                "high_severity": {
                    "filter": {"range": {"rule.level": {"gte": high_severity_level}}}
                },
            },
        }
        result = await self._search(self._alerts_index_pattern, body)
        total = result.get("hits", {}).get("total", {}).get("value", 0)
        aggs = result.get("aggregations", {})
        max_level = aggs.get("max_level", {}).get("value")
        return {
            "total_24h": total,
            "max_level_24h": int(max_level) if max_level is not None else None,
            "high_severity_24h": aggs.get("high_severity", {}).get("doc_count", 0),
        }


class WazuhManagerError(Exception):
    """Raised when a request to the Wazuh Manager REST API fails."""


class WazuhManagerClient:
    """Queries the Wazuh Manager API for each agent's live connection status.

    This is a different service from the indexer (typically port 55000, not 9200/443)
    with a different auth model: a short-lived JWT obtained via HTTP Basic Auth against
    POST /security/user/authenticate, then sent as a Bearer token on every other call.
    The token is cached and only re-fetched once the API actually rejects it, rather
    than re-authenticating on every poll.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        base_url: str,
        username: str,
        password: str,
        verify_ssl: bool = True,
    ) -> None:
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._ssl: bool | None = None if verify_ssl else False
        self._token: str | None = None

    async def _async_authenticate(self) -> str:
        url = f"{self._base_url}/security/user/authenticate"
        auth = aiohttp.BasicAuth(self._username, self._password)
        try:
            async with self._session.post(
                url, auth=auth, ssl=self._ssl, timeout=_REQUEST_TIMEOUT
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise WazuhManagerError(f"HTTP {resp.status} authenticating to {url}: {text[:200]}")
                payload = await resp.json()
        except aiohttp.ClientError as err:
            raise WazuhManagerError(f"Error authenticating to {url}: {err}") from err

        token = payload.get("data", {}).get("token")
        if not token:
            raise WazuhManagerError("Wazuh Manager API did not return an auth token")
        self._token = token
        return token

    async def async_get_agent_statuses(self) -> dict[str, dict[str, Any]]:
        """Return {agent_name: {"id": ..., "status": ...}} for every real agent.

        Excludes agent id "000", the Manager's own pseudo-agent entry - it isn't a
        scanned asset and showing it as one would just be confusing noise.
        status is "active", "disconnected", "never_connected", or "pending".
        """
        token = self._token or await self._async_authenticate()
        url = f"{self._base_url}/agents?select=id,name,status"

        for attempt in range(2):
            try:
                async with self._session.get(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    ssl=self._ssl,
                    timeout=_REQUEST_TIMEOUT,
                ) as resp:
                    if resp.status == 401 and attempt == 0:
                        token = await self._async_authenticate()
                        continue
                    if resp.status != 200:
                        text = await resp.text()
                        raise WazuhManagerError(f"HTTP {resp.status} from {url}: {text[:200]}")
                    payload = await resp.json()
                    break
            except aiohttp.ClientError as err:
                raise WazuhManagerError(f"Error querying {url}: {err}") from err
        else:  # pragma: no cover - unreachable, loop always breaks or raises
            payload = {}

        items = payload.get("data", {}).get("affected_items", [])
        return {
            item["name"]: {"id": item.get("id"), "status": item.get("status", "unknown")}
            for item in items
            if item.get("name") and item.get("id") != "000"
        }


def _severity_counts(buckets: list[dict[str, Any]]) -> dict[str, int]:
    """Map OpenSearch terms-agg buckets to a fixed critical/high/medium/low dict.

    Bucket keys are matched case-insensitively since the severity field's exact
    casing ("High" vs "high") depends on how the Wazuh vulnerability scanner wrote it.
    """
    counts = {bucket["key"].lower(): bucket["doc_count"] for bucket in buckets}
    return {
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
    }
