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
                        "by_severity": {"terms": {"field": "vulnerability.severity", "size": 10}}
                    },
                },
            },
        }
        result = await self._search(self._vuln_index_pattern, body)
        aggs = result.get("aggregations", {})
        total = result.get("hits", {}).get("total", {}).get("value", 0)

        global_counts = _severity_counts(aggs.get("by_severity", {}).get("buckets", []))
        global_counts["total"] = total

        per_agent: dict[str, dict[str, int]] = {}
        for bucket in aggs.get("by_agent", {}).get("buckets", []):
            counts = _severity_counts(bucket.get("by_severity", {}).get("buckets", []))
            counts["total"] = bucket["doc_count"]
            per_agent[bucket["key"]] = counts

        return {"global": global_counts, "by_agent": per_agent}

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
