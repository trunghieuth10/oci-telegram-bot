"""Application configuration loaded from environment variables."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime settings for the OCI Telegram Bot."""

    bot_token: str = field(repr=False)
    vault_master_key: bytes = field(repr=False)
    database_path: str = "data/oci_bot.db"
    max_concurrent_oci_calls: int = 10
    default_max_accounts_per_user: int = 5
    default_max_jobs_per_user: int = 3
    rate_limit_seconds: float = 1.0
    admin_user_ids: frozenset[int] = field(default_factory=frozenset)
    webhook_url: str = ""
    webhook_secret: str = field(default="", repr=False)
    event_poll_interval_seconds: float = 60.0
    alert_cpu_threshold: float = 75.0
    alert_mem_threshold: float = 75.0
    alert_disk_threshold: float = 75.0
    alert_interval_seconds: float = 60.0
    alert_cooldown_seconds: float = 900.0
    alert_disk_path: str = "/"
    hunt_min_retry_seconds: float = 110.0
    hunt_max_retry_seconds: float = 125.0
    hunt_report_interval_seconds: float = 10800.0
    log_timezone: str = "Asia/Ho_Chi_Minh"
    log_level: str = "INFO"

    @staticmethod
    def _load_dotenv_if_present(dotenv_path: Path | None = None) -> None:
        path = dotenv_path or Path(".env")
        if not path.is_file():
            return
        try:
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                    val = val[1:-1]
                if key:
                    os.environ.setdefault(key, val)
        except OSError:
            return

    @classmethod
    def from_env(cls) -> Settings:
        """Load and validate configuration from environment variables."""
        cls._load_dotenv_if_present()
        bot_token = os.environ.get("BOT_TOKEN", "").strip()
        if not bot_token:
            raise ValueError("BOT_TOKEN environment variable is required.")

        raw_master_key = os.environ.get("VAULT_MASTER_KEY", "").strip()
        if not raw_master_key:
            raise ValueError("VAULT_MASTER_KEY environment variable is required.")

        try:
            master_key = base64.urlsafe_b64decode(raw_master_key.encode("utf-8"))
        except Exception as exc:
            raise ValueError("VAULT_MASTER_KEY must be valid base64.") from exc

        if len(master_key) != 32:
            raise ValueError("VAULT_MASTER_KEY must decode to exactly 32 bytes (256 bits).")

        raw_admins = os.environ.get("ADMIN_USER_IDS", "")
        admin_ids = frozenset(
            int(item.strip()) for item in raw_admins.split(",") if item.strip().isdigit()
        )

        def _env_str(key: str, default: str) -> str:
            return os.environ.get(key, "").strip() or default

        def _env_int(key: str, default: int) -> int:
            raw = os.environ.get(key, "").strip()
            return int(raw) if raw else default

        def _env_float(key: str, default: float) -> float:
            raw = os.environ.get(key, "").strip()
            return float(raw) if raw else default

        return cls(
            bot_token=bot_token,
            vault_master_key=master_key,
            database_path=_env_str("DATABASE_PATH", "data/oci_bot.db"),
            max_concurrent_oci_calls=_env_int("MAX_CONCURRENT_OCI_CALLS", 10),
            default_max_accounts_per_user=_env_int("DEFAULT_MAX_ACCOUNTS", 5),
            default_max_jobs_per_user=_env_int("DEFAULT_MAX_JOBS", 3),
            rate_limit_seconds=_env_float("RATE_LIMIT_SECONDS", 1.0),
            admin_user_ids=admin_ids,
            webhook_url=os.environ.get("WEBHOOK_URL", "").strip(),
            webhook_secret=os.environ.get("WEBHOOK_SECRET", "").strip(),
            event_poll_interval_seconds=_env_float("EVENT_POLL_INTERVAL_SECONDS", 60.0),
            alert_cpu_threshold=_env_float("ALERT_CPU_THRESHOLD", 75.0),
            alert_mem_threshold=_env_float("ALERT_MEM_THRESHOLD", 75.0),
            alert_disk_threshold=_env_float("ALERT_DISK_THRESHOLD", 75.0),
            alert_interval_seconds=_env_float("ALERT_INTERVAL_SECONDS", 60.0),
            alert_cooldown_seconds=_env_float("ALERT_COOLDOWN_SECONDS", 900.0),
            alert_disk_path=_env_str("ALERT_DISK_PATH", "/"),
            hunt_min_retry_seconds=_env_float("HUNT_MIN_RETRY_SECONDS", 110.0),
            hunt_max_retry_seconds=_env_float("HUNT_MAX_RETRY_SECONDS", 125.0),
            hunt_report_interval_seconds=_env_float("HUNT_REPORT_INTERVAL_SECONDS", 10800.0),
            log_timezone=_env_str("LOG_TIMEZONE", "Asia/Ho_Chi_Minh"),
            log_level=_env_str("LOG_LEVEL", "INFO").upper(),
        )
