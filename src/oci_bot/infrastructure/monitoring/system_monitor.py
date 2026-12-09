"""Host CPU, memory, and disk threshold monitor that alerts bot admins on Telegram."""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Dict, Iterable, Optional, Tuple

logger = logging.getLogger(__name__)

AdminNotifier = Callable[[int, str], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class HostMetrics:
    """Snapshot of host resource utilization percentages."""

    cpu_percent: float
    memory_percent: float
    disk_percent: float


class SystemMonitor:
    """Periodically checks host CPU, memory, and disk usage and alerts bot admins."""

    def __init__(
        self,
        *,
        admin_ids: Iterable[int],
        notifier: Optional[AdminNotifier] = None,
        disk_path: str = "/",
        cpu_threshold: float = 85.0,
        memory_threshold: float = 85.0,
        disk_threshold: float = 85.0,
        check_interval_seconds: float = 60.0,
        cooldown_seconds: float = 900.0,
    ) -> None:
        self._admin_ids = tuple(admin_ids)
        self._notifier = notifier
        self._disk_path = disk_path
        self._cpu_threshold = cpu_threshold
        self._memory_threshold = memory_threshold
        self._disk_threshold = disk_threshold
        self._check_interval = check_interval_seconds
        self._cooldown = cooldown_seconds
        self._last_alert_at: Dict[str, float] = {}
        self._prev_cpu_sample: Optional[Tuple[int, int]] = None
        self._task: Optional[asyncio.Task[None]] = None

    def set_thresholds(self, cpu: float, mem: float, disk: float) -> None:
        """Live-update resource alert thresholds from Admin Panel."""
        self._cpu_threshold = cpu
        self._memory_threshold = mem
        self._disk_threshold = disk

    def get_thresholds(self) -> Tuple[float, float, float]:
        """Return current CPU, memory, and disk alert thresholds."""
        return self._cpu_threshold, self._memory_threshold, self._disk_threshold

    def start(self) -> None:
        """Start the background host monitoring loop."""
        if not self._admin_ids:
            logger.info("SystemMonitor disabled: no ADMIN_USER_IDS configured.")
            return
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run_loop(), name="host-system-monitor")

    async def stop(self) -> None:
        """Stop the background host monitoring loop."""
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    def collect_metrics(self) -> HostMetrics:
        """Read host CPU, memory, and disk utilization using standard Linux /proc + shutil."""
        return HostMetrics(
            cpu_percent=self._read_cpu_percent(),
            memory_percent=self._read_memory_percent(),
            disk_percent=self._read_disk_percent(),
        )

    def _read_cpu_percent(self) -> float:
        stat_path = Path("/proc/stat")
        if not stat_path.exists():
            return 0.0
        first_line = stat_path.read_text(encoding="utf-8").splitlines()[0]
        parts = first_line.split()
        if parts[0] != "cpu" or len(parts) < 5:
            return 0.0
        values = [int(x) for x in parts[1:]]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)

        if self._prev_cpu_sample is None:
            self._prev_cpu_sample = (idle, total)
            return 0.0

        prev_idle, prev_total = self._prev_cpu_sample
        self._prev_cpu_sample = (idle, total)
        delta_total = total - prev_total
        delta_idle = idle - prev_idle
        if delta_total <= 0:
            return 0.0
        return round((1.0 - (delta_idle / delta_total)) * 100.0, 1)

    @staticmethod
    def _read_memory_percent() -> float:
        meminfo_path = Path("/proc/meminfo")
        if not meminfo_path.exists():
            return 0.0
        info: Dict[str, int] = {}
        for line in meminfo_path.read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            key, rest = line.split(":", maxsplit=1)
            num_token = rest.strip().split()[0]
            if num_token.isdigit():
                info[key] = int(num_token)
        total = info.get("MemTotal", 0)
        available = info.get("MemAvailable", info.get("MemFree", 0))
        if total <= 0:
            return 0.0
        return round(((total - available) / total) * 100.0, 1)

    def _read_disk_percent(self) -> float:
        usage = shutil.disk_usage(self._disk_path)
        if usage.total <= 0:
            return 0.0
        return round((usage.used / usage.total) * 100.0, 1)

    async def check_once(self, now: Optional[float] = None) -> int:
        """Evaluate metrics against thresholds and send alerts to admins if exceeded."""
        if not self._admin_ids or self._notifier is None:
            return 0
        metrics = self.collect_metrics()
        current_time = time.monotonic() if now is None else now
        breaches = []
        for metric_name, value, threshold in (
            ("CPU", metrics.cpu_percent, self._cpu_threshold),
            ("Memory", metrics.memory_percent, self._memory_threshold),
            ("Disk", metrics.disk_percent, self._disk_threshold),
        ):
            if value >= threshold:
                last_sent = self._last_alert_at.get(metric_name, -self._cooldown - 1.0)
                if current_time - last_sent >= self._cooldown:
                    self._last_alert_at[metric_name] = current_time
                    breaches.append(f"- {metric_name}: {value:.1f}% (threshold {threshold:.1f}%)")

        if not breaches:
            return 0

        alert_msg = (
            "Host Resource Alert (TeleOCI Bot):\n"
            + "\n".join(breaches)
            + f"\nSnapshot -> CPU: {metrics.cpu_percent:.1f}% | "
            f"RAM: {metrics.memory_percent:.1f}% | Disk: {metrics.disk_percent:.1f}%"
        )
        for admin_id in self._admin_ids:
            try:
                await self._notifier(admin_id, alert_msg)
            except Exception as exc:
                logger.warning("Failed to send resource alert to admin %s: %s", admin_id, exc)
        return len(breaches)

    async def _run_loop(self) -> None:
        while True:
            await self.check_once()
            await asyncio.sleep(self._check_interval)
