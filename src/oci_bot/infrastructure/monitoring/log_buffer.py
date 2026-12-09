"""In-memory ring-buffer logging handler for Admin /log inspection."""

from __future__ import annotations

import logging
from collections import deque
from datetime import datetime, timezone
from typing import List
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


class TimezoneFormatter(logging.Formatter):
    """Logging formatter rendering timestamps in the configured dynamic timezone."""

    def __init__(self, fmt: str, tz_name: str = "Asia/Ho_Chi_Minh") -> None:
        super().__init__(fmt)
        try:
            self._tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            self._tz = timezone.utc  # type: ignore[assignment]

    def set_timezone(self, tz_name: str) -> None:
        try:
            self._tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            pass

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:  # noqa: N802
        dt = datetime.fromtimestamp(record.created, tz=self._tz)
        return dt.strftime(datefmt or "%Y-%m-%d %H:%M:%S %Z")


class MemoryLogHandler(logging.Handler):
    """Stores recent formatted application log lines in a bounded ring buffer."""

    def __init__(self, maxlen: int = 200, tz_name: str = "Asia/Ho_Chi_Minh") -> None:
        super().__init__()
        self._buffer: deque[str] = deque(maxlen=maxlen)
        self._tz_formatter = TimezoneFormatter(
            "%(asctime)s | %(levelname)s | %(message)s", tz_name=tz_name
        )
        self.setFormatter(self._tz_formatter)

    def set_timezone(self, tz_name: str) -> None:
        """Live-update log timestamp timezone."""
        self._tz_formatter.set_timezone(tz_name)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            self._buffer.append(msg)
        except Exception:
            self.handleError(record)

    def get_recent(self, limit: int = 15) -> List[str]:
        """Return the most recent `limit` formatted server log lines."""
        if limit <= 0:
            return []
        return list(self._buffer)[-limit:]
