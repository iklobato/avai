"""NetAPI compromised IPs — addresses that attacked NetAPI's honeypot
sensors in the last 48 hours.

No key. The feed is a CSV rebuilt every hour (about 29,000 addresses,
CC BY 4.0); we fetch it once per ttl and membership-test against it.
Cheap, no per-IP API call.

https://netapi.com/api2/?method=compromised&dataset_type=ip&format=csv
"""

from __future__ import annotations

import csv
import io
from typing import Any, ClassVar

from avai.enrichers.base import Evidence, Indicator, IndicatorType, VerdictHint
from avai.enrichers.feed import FeedEnricher
from avai.enrichers.reply import ApiReply

URL = "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=csv"
SUSPICIOUS_CONFIDENCE = 0.8
DETAIL_FIELDS = (
    "top_threat",
    "threats",
    "first_seen",
    "last_seen",
    "country",
    "asn",
    "as_name",
    "sensors",
)


class NetApiEntry(ApiReply):
    """One address seen attacking the sensors."""

    ip: object = ""
    top_threat: object = None


class NetApiEnricher(FeedEnricher[NetApiEntry]):
    name = "netapi"
    supports_types = frozenset({IndicatorType.IPV4})
    requires_token: ClassVar[str | None] = None
    ttl_hours = 6  # the feed itself is rebuilt hourly
    rate_host = "netapi.com"
    rate_per_second = 1.0
    feed_url = URL

    def decode(self, response: Any) -> Any:
        return list(csv.DictReader(io.StringIO(response.text)))

    def index(self, body: Any) -> dict[str, NetApiEntry]:
        entries = [NetApiEntry.model_validate(row) for row in body or []]
        return {str(entry.ip).strip(): entry for entry in entries if entry.ip}

    def fetch(self, indicator: Indicator) -> Evidence | None:
        hit = self.entry(indicator.value)
        if hit is None:
            return None
        threat = hit.top_threat or "?"
        return Evidence(
            source=self.name,
            indicator=indicator,
            verdict_hint=VerdictHint.SUSPICIOUS,
            confidence=SUSPICIOUS_CONFIDENCE,
            summary=f"NetAPI: attacked honeypot sensors in the last 48 h (top threat={threat})",
            details=hit.given(DETAIL_FIELDS),
        )
