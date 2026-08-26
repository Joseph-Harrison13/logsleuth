"""The normalized event.

Every reader turns whatever its format looks like into one of these, so a
detection rule never has to know whether it came from pino JSON, an nginx
access log, or something else added later. The field names are the ones a rule
author would reach for.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    source_ip: str = "-"
    method: str = "-"
    path: str = "-"
    status: int = 0
    user_agent: str = "-"
    bytes_sent: int = 0
    # Anything format-specific a rule might still want to match on.
    extra: dict[str, Any] = field(default_factory=dict)
    # The original line, kept so a finding can quote real evidence.
    raw: str = ""

    def get(self, name: str) -> Any:
        """Field lookup by name, used by rule filters.

        `extra` is consulted last so a format can expose additional fields
        without being able to shadow a core one.
        """
        if name in _CORE_FIELDS:
            return getattr(self, name)
        return self.extra.get(name)


_CORE_FIELDS = frozenset(
    {"timestamp", "source_ip", "method", "path", "status", "user_agent", "bytes_sent"}
)


def utc(ts: float) -> datetime:
    """Epoch seconds -> aware UTC datetime.

    Everything downstream compares and buckets timestamps, so a naive datetime
    anywhere is a bug waiting to happen at a DST boundary.
    """
    return datetime.fromtimestamp(ts, tz=timezone.utc)
