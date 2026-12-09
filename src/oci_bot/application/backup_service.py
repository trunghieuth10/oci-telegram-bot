"""Dynamic DB-first configuration service and multi-target S3/R2 backup scheduler."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import math
import re
import shutil
import sqlite3
import tarfile
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from oci_bot.config import Settings
from oci_bot.domain.models import BackupTarget, validate_public_http_url
from oci_bot.infrastructure.backup.s3_client import S3ObjectInfo, S3SigV4Client
from oci_bot.infrastructure.crypto.vault import AesGcmVault
from oci_bot.infrastructure.db.repository import SqliteRepository

logger = logging.getLogger(__name__)
_BOT_BACKUP_NAME_RE = re.compile(r"^teleoci-\d{8}-\d{6}-[0-9a-f]{8}\.tar\.gz$")


def _is_bot_backup_key(key: str) -> bool:
    return bool(_BOT_BACKUP_NAME_RE.match(key.rsplit("/", 1)[-1]))

# Settings keys that can be overridden in SQLite app_settings via Telegram /admin
SECRET_SETTING_KEYS = frozenset({"webhook_secret"})
EDITABLE_SETTING_KEYS = (
    "hunt_min_retry_seconds",
    "hunt_max_retry_seconds",
    "hunt_report_interval_seconds",
    "alert_cpu_threshold",
    "alert_mem_threshold",
    "alert_disk_threshold",
    "vm_overload_cpu_threshold",
    "vm_overload_mem_threshold",
    "alert_cooldown_seconds",
    "log_timezone",
    "webhook_url",
    "webhook_secret",
    "event_poll_interval_seconds",
    "rate_limit_seconds",
    "maintenance_mode",
    "backup_change_interval_seconds",
    "backup_unchanged_interval_seconds",
    "ssh_idle_timeout_seconds",
    "ssh_command_timeout_seconds",
    "backup_telegram_recipients",
    "reply_keyboard_enabled",
    "reply_keyboard_buttons",
    "auto_delete_user_messages",
    "bot_name",
    "bot_description",
    "bot_short_description",
    "always_free_max_a1_ocpus",
    "always_free_max_a1_memory_gb",
    "always_free_max_boot_volume_gb",
    "backup_encrypt_bundles",
    "oci_threadpool_workers",
)


class DynamicConfigService:
    """Resolves runtime config from SQLite app_settings first, falling back to .env Settings."""

    def __init__(
        self,
        repo: SqliteRepository,
        vault: AesGcmVault,
        env_settings: Settings,
    ) -> None:
        self._repo = repo
        self._vault = vault
        self._env = env_settings
        self._cache: Dict[str, str] = {}
        self._reload_hooks: List[Callable[[Dict[str, str]], None]] = []

    def register_reload_hook(self, hook: Callable[[Dict[str, str]], None]) -> None:
        """Register a callback invoked whenever dynamic settings are loaded or changed."""
        self._reload_hooks.append(hook)

    def _env_defaults(self) -> Dict[str, str]:
        return {
            "hunt_min_retry_seconds": str(self._env.hunt_min_retry_seconds),
            "hunt_max_retry_seconds": str(self._env.hunt_max_retry_seconds),
            "hunt_report_interval_seconds": str(self._env.hunt_report_interval_seconds),
            "alert_cpu_threshold": str(self._env.alert_cpu_threshold),
            "alert_mem_threshold": str(self._env.alert_mem_threshold),
            "alert_disk_threshold": str(self._env.alert_disk_threshold),
            "vm_overload_cpu_threshold": "75.0",
            "vm_overload_mem_threshold": "75.0",
            "alert_cooldown_seconds": str(self._env.alert_cooldown_seconds),
            "log_timezone": self._env.log_timezone,
            "webhook_url": self._env.webhook_url,
            "webhook_secret": self._env.webhook_secret,
            "event_poll_interval_seconds": str(self._env.event_poll_interval_seconds),
            "rate_limit_seconds": str(self._env.rate_limit_seconds),
            "maintenance_mode": "0",
            "backup_change_interval_seconds": "3600",
            "backup_unchanged_interval_seconds": "86400",
            "ssh_idle_timeout_seconds": "900",
            "ssh_command_timeout_seconds": "900",
            "backup_telegram_recipients": "",
            "reply_keyboard_enabled": "1",
            "reply_keyboard_buttons": "ALL",
            "auto_delete_user_messages": "0",
            "bot_name": "",
            "bot_description": "",
            "bot_short_description": "",
            "always_free_max_a1_ocpus": "2.0",
            "always_free_max_a1_memory_gb": "12.0",
            "always_free_max_boot_volume_gb": "200",
            "backup_encrypt_bundles": "1",
            "oci_threadpool_workers": "32",
        }

    async def _store_encrypted(self, key: str, value: str) -> None:
        # Encrypt all config values (even empty string wrapped in JSON) with AES-256-GCM
        payload = json.dumps({"v": value})
        ct, nonce = self._vault.encrypt(payload, telegram_user_id=0)
        await self._repo.set_app_setting(
            key, plain_value=None, encrypted_value=ct, nonce=nonce, is_secret=True
        )

    def _decrypt_stored(self, row: dict[str, Any]) -> Optional[str]:
        if row["encrypted_value"] and row["nonce"]:
            raw = self._vault.decrypt(
                row["encrypted_value"], row["nonce"], telegram_user_id=0
            )
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and "v" in parsed:
                    return str(parsed["v"])
            except json.JSONDecodeError:
                return raw
            return raw
        if row["plain_value"] is not None:
            return str(row["plain_value"])
        return None

    async def load(self) -> Dict[str, str]:
        """Migrate missing .env keys into encrypted DB storage, load all settings, and reload."""
        defaults = self._env_defaults()
        rows = await self._repo.list_app_settings()
        existing_map = {str(r["key"]): r for r in rows}

        # Migrate any missing .env setting into encrypted DB storage
        for key, env_val in defaults.items():
            if key not in existing_map:
                await self._store_encrypted(key, env_val)

        # Re-read and auto-upgrade any legacy plaintext rows to AES-256-GCM
        merged = dict(defaults)
        for row in await self._repo.list_app_settings():
            key = str(row["key"])
            try:
                val = self._decrypt_stored(row)
                if val is not None:
                    if key in EDITABLE_SETTING_KEYS:
                        val = self.validate_setting(key, val)
                    merged[key] = val
                    if not row["is_secret"] or row["plain_value"] is not None:
                        await self._store_encrypted(key, val)
            except Exception as exc:
                logger.warning(
                    "Ignoring invalid/corrupted app_setting '%s', using default: %s", key, exc
                )

        self._cache = merged
        for hook in self._reload_hooks:
            try:
                hook(merged)
            except Exception as exc:
                logger.warning("Dynamic config reload hook failed: %s", exc)
        return merged

    @staticmethod
    def validate_setting(key: str, value: str) -> str:
        """Validate and normalize an editable setting value before persisting."""
        if key not in EDITABLE_SETTING_KEYS:
            raise ValueError(f"Unsupported setting key: {key}")
        val = (value or "").strip()

        if key in (
            "maintenance_mode",
            "reply_keyboard_enabled",
            "auto_delete_user_messages",
            "backup_encrypt_bundles",
        ):
            low = val.lower()
            if low in ("1", "true", "on", "yes"):
                return "1"
            if low in ("0", "false", "off", "no"):
                return "0"
            raise ValueError(f"{key} must be 0 or 1.")

        if key == "reply_keyboard_buttons":
            upper = val.upper()
            if upper in ("ALL", "NONE", ""):
                return upper or "ALL"
            items = [x.strip().lower() for x in val.split(",") if x.strip()]
            return ",".join(dict.fromkeys(items))



        if key == "log_timezone":
            if not val:
                raise ValueError("log_timezone cannot be empty.")
            try:
                ZoneInfo(val)
            except ZoneInfoNotFoundError as exc:
                raise ValueError(f"Unknown timezone '{val}'. Example: Asia/Ho_Chi_Minh") from exc
            return val

        if key == "webhook_url":
            return validate_public_http_url(val)

        if key == "webhook_secret":
            return val

        if key == "backup_telegram_recipients":
            if not val:
                return ""
            items = [x.strip() for x in val.split(",") if x.strip()]
            for item in items:
                if not item.lstrip("-").isdigit():
                    raise ValueError(
                        "backup_telegram_recipients must be comma-separated Telegram numeric IDs."
                    )
            return ",".join(items)

        float_bounds: Dict[str, tuple[float, float | None]] = {
            "hunt_min_retry_seconds": (10.0, 86400.0),
            "hunt_max_retry_seconds": (10.0, 86400.0),
            "hunt_report_interval_seconds": (0.0, 604800.0),
            "alert_cpu_threshold": (1.0, 100.0),
            "alert_mem_threshold": (1.0, 100.0),
            "alert_disk_threshold": (1.0, 100.0),
            "vm_overload_cpu_threshold": (1.0, 100.0),
            "vm_overload_mem_threshold": (1.0, 100.0),
            "alert_cooldown_seconds": (10.0, 604800.0),
            "event_poll_interval_seconds": (5.0, 86400.0),
            "rate_limit_seconds": (0.0, 60.0),
            "backup_change_interval_seconds": (60.0, 604800.0),
            "backup_unchanged_interval_seconds": (60.0, 2592000.0),
            "ssh_idle_timeout_seconds": (30.0, 86400.0),
            "ssh_command_timeout_seconds": (10.0, 86400.0),
            "always_free_max_a1_ocpus": (1.0, 64.0),
            "always_free_max_a1_memory_gb": (1.0, 512.0),
            "always_free_max_boot_volume_gb": (47.0, 32768.0),
            "oci_threadpool_workers": (4.0, 256.0),
        }
        if key in float_bounds:
            lo, hi = float_bounds[key]
            try:
                num = float(val)
            except ValueError as exc:
                raise ValueError(f"{key} must be a valid number.") from exc
            if not math.isfinite(num) or num < lo or (hi is not None and num > hi):
                hi_str = f" and <= {hi:g}" if hi is not None else ""
                raise ValueError(f"{key} must be >= {lo:g}{hi_str}.")
            return str(num)

        return val

    async def set_setting(self, key: str, value: str) -> Dict[str, str]:
        """Validate, persist as AES-256-GCM encrypted override in SQLite, and hot-reload."""
        normalized = self.validate_setting(key, value)
        await self._store_encrypted(key, normalized)
        return await self.load()

    async def reset_setting(self, key: str) -> Dict[str, str]:
        """Delete a DB override so the setting reverts to its .env value."""
        await self._repo.delete_app_setting(key)
        return await self.load()

    async def get_sources_map(self) -> Dict[str, str]:
        """Return 'DB' or '.env' source indicator for each editable key."""
        db_keys = {str(r["key"]) for r in await self._repo.list_app_settings()}
        return {k: ("DB" if k in db_keys else ".env") for k in EDITABLE_SETTING_KEYS}

    def get(self, key: str, default: str = "") -> str:
        """Read a cached setting value."""
        return self._cache.get(key, default)


class BackupService:
    """Manages multi-target S3/R2 backups with 1h-change / 24h-heartbeat cadence & 30d cleanup."""

    def __init__(
        self,
        repo: SqliteRepository,
        vault: AesGcmVault,
        db_path: str,
        s3_client: Optional[S3SigV4Client] = None,
        check_interval_seconds: float = 3600.0,
    ) -> None:
        self._repo = repo
        self._vault = vault
        self._db_path = db_path
        self._s3 = s3_client or S3SigV4Client()
        self._check_interval = check_interval_seconds
        self.change_interval_seconds: float = 3600.0
        self.unchanged_interval_seconds: float = 86400.0
        self._telegram_recipients: List[int] = []
        self.encrypt_bundles: bool = False
        self._telegram_sender: Optional[
            Callable[[int, bytes, str, str], Awaitable[None]]
        ] = None
        self.last_tg_hash: Optional[str] = None
        self.last_tg_backup_at: Optional[datetime] = None
        self.last_tg_status: Optional[str] = None
        self._tz = ZoneInfo("Asia/Ho_Chi_Minh")
        self._task: Optional[asyncio.Task[None]] = None

    def set_telegram_sender(
        self, sender: Callable[[int, bytes, str, str], Awaitable[None]]
    ) -> None:
        """Attach an async callback to send backup .tar.gz archives to Telegram."""
        self._telegram_sender = sender

    def set_telegram_recipients(self, recipient_ids: List[int]) -> None:
        """Configure which Admin Telegram IDs receive scheduled/manual backups."""
        seen: set[int] = set()
        ordered: List[int] = []
        for uid in recipient_ids:
            if uid not in seen:
                seen.add(uid)
                ordered.append(uid)
        self._telegram_recipients = ordered

    def get_telegram_recipients(self) -> List[int]:
        """Return currently configured Admin Telegram backup recipients."""
        return list(self._telegram_recipients)

    def set_timezone(self, tz_name: str) -> None:
        try:
            self._tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            pass

    def set_intervals(self, change_seconds: float, unchanged_seconds: float) -> None:
        """Live-update backup intervals for changed (1h) and unchanged (24h) runs."""
        self.change_interval_seconds = max(60.0, change_seconds)
        self.unchanged_interval_seconds = max(300.0, unchanged_seconds)

    def start(self) -> None:
        """Start the hourly background backup & retention loop."""
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run_loop(), name="s3-backup-scheduler")

    async def stop(self) -> None:
        """Stop the background backup loop gracefully."""
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def add_target(
        self,
        *,
        name: str,
        endpoint_url: str,
        bucket: str,
        region: str,
        prefix: str,
        access_key_id: str,
        secret_access_key: str,
        retention_days: int = 30,
    ) -> BackupTarget:
        """Encrypt S3/R2 secret key with AES-256-GCM and save a new backup stream."""
        ct, nonce = self._vault.encrypt(secret_access_key.strip(), telegram_user_id=0)
        clean_prefix = prefix.strip().strip("/")
        if clean_prefix:
            clean_prefix += "/"
        target = BackupTarget(
            id=str(uuid.uuid4()),
            name=name.strip(),
            endpoint_url=endpoint_url.strip().rstrip("/"),
            bucket=bucket.strip(),
            region=region.strip() or "auto",
            prefix=clean_prefix,
            access_key_id=access_key_id.strip(),
            encrypted_secret_key=ct,
            secret_nonce=nonce,
            retention_days=max(1, retention_days),
            enabled=True,
            last_status="Pending first run",
        )
        await self._repo.add_backup_target(target)
        return target

    async def list_targets(self) -> List[BackupTarget]:
        return await self._repo.list_backup_targets()

    async def get_target(self, target_id: str) -> Optional[BackupTarget]:
        return await self._repo.get_backup_target(target_id)

    async def toggle_target(self, target_id: str) -> Optional[BackupTarget]:
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            return None
        target.enabled = not target.enabled
        await self._repo.update_backup_target(target)
        return target

    async def update_retention(self, target_id: str, days: int) -> Optional[BackupTarget]:
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            return None
        target.retention_days = max(1, days)
        await self._repo.update_backup_target(target)
        return target

    async def update_keep_last_n(self, target_id: str, keep_last_n: int) -> Optional[BackupTarget]:
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            return None
        target.keep_last_n = max(0, int(keep_last_n))
        await self._repo.update_backup_target(target)
        return target

    async def delete_all_objects(self, target_id: str) -> int:
        """Delete all stored backup objects in the given S3/R2 stream."""
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            raise ValueError("Backup stream not found.")
        secret_key = self._vault.decrypt(
            target.encrypted_secret_key, target.secret_nonce, telegram_user_id=0
        )
        objs = await self._s3.list_objects(
            endpoint_url=target.endpoint_url,
            bucket=target.bucket,
            region=target.region,
            access_key_id=target.access_key_id,
            secret_access_key=secret_key,
            prefix=target.prefix,
        )
        deleted = 0
        for obj in objs:
            if not _is_bot_backup_key(obj.key):
                continue
            await self._s3.delete_object(
                endpoint_url=target.endpoint_url,
                bucket=target.bucket,
                region=target.region,
                access_key_id=target.access_key_id,
                secret_access_key=secret_key,
                key=obj.key,
            )
            deleted += 1
        return deleted

    async def delete_target(self, target_id: str) -> bool:
        return await self._repo.delete_backup_target(target_id)

    async def list_target_objects(self, target_id: str) -> List[S3ObjectInfo]:
        """List stored backup objects in the given S3/R2 stream, newest first."""
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            raise ValueError("Backup stream not found.")
        secret_key = self._vault.decrypt(
            target.encrypted_secret_key, target.secret_nonce, telegram_user_id=0
        )
        objs = await self._s3.list_objects(
            endpoint_url=target.endpoint_url,
            bucket=target.bucket,
            region=target.region,
            access_key_id=target.access_key_id,
            secret_access_key=secret_key,
            prefix=target.prefix,
        )
        return sorted(objs, key=lambda o: o.last_modified, reverse=True)

    async def download_target_object(self, target_id: str, key: str) -> bytes:
        """Download a specific backup object's bytes from S3/R2."""
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            raise ValueError("Backup stream not found.")
        secret_key = self._vault.decrypt(
            target.encrypted_secret_key, target.secret_nonce, telegram_user_id=0
        )
        return await self._s3.get_object(
            endpoint_url=target.endpoint_url,
            bucket=target.bucket,
            region=target.region,
            access_key_id=target.access_key_id,
            secret_access_key=secret_key,
            key=key,
        )

    async def delete_target_object(self, target_id: str, key: str) -> None:
        """Delete a specific backup object from S3/R2."""
        target = await self._repo.get_backup_target(target_id)
        if target is None:
            raise ValueError("Backup stream not found.")
        secret_key = self._vault.decrypt(
            target.encrypted_secret_key, target.secret_nonce, telegram_user_id=0
        )
        await self._s3.delete_object(
            endpoint_url=target.endpoint_url,
            bucket=target.bucket,
            region=target.region,
            access_key_id=target.access_key_id,
            secret_access_key=secret_key,
            key=key,
        )


    def _create_snapshot_bundle(self, settings_rows: List[dict[str, Any]]) -> tuple[bytes, str]:
        """Build a consistent .tar.gz containing the SQLite DB snapshot and config JSON."""
        with tempfile.TemporaryDirectory(prefix="teleoci_bk_") as tmpdir:
            db_copy = Path(tmpdir) / "oci_bot.db"
            if self._db_path != ":memory:" and Path(self._db_path).exists():
                src_conn = sqlite3.connect(self._db_path)
                dst_conn = sqlite3.connect(str(db_copy))
                try:
                    src_conn.backup(dst_conn)
                finally:
                    dst_conn.close()
                    src_conn.close()
                db_bytes = db_copy.read_bytes()
            else:
                db_bytes = b""

        # Hash canonical DB bytes + non-timestamped settings for deterministic change detection
        clean_settings = [
            {
                "key": r["key"],
                "plain_value": r["plain_value"],
                "is_secret": r["is_secret"],
            }
            for r in settings_rows
        ]
        settings_bytes = json.dumps(clean_settings, sort_keys=True).encode("utf-8")
        content_hash = hashlib.sha256(db_bytes + settings_bytes).hexdigest()

        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(name="oci_bot.db")
            info.size = len(db_bytes)
            tf.addfile(info, io.BytesIO(db_bytes))
        return tar_buf.getvalue(), content_hash

    async def restore_from_bundle(self, bundle_bytes: bytes) -> Dict[str, Any]:
        """Validate and atomically restore SQLite DB and/or settings from a .tar.gz backup."""
        if not bundle_bytes:
            raise ValueError("Empty backup archive.")
        max_archive_bytes = 50 * 1024 * 1024
        max_member_bytes = 100 * 1024 * 1024
        if len(bundle_bytes) > max_archive_bytes:
            raise ValueError("Backup archive exceeds the 50 MB safety limit.")

        raw_payload = bundle_bytes
        if raw_payload.startswith(self._vault.BACKUP_MAGIC):
            raw_payload = self._vault.decrypt_bytes(raw_payload, context_id=0)

        def _extract_sync() -> tuple[bytes, Optional[str]]:
            db_data = b""
            settings_raw: Optional[str] = None
            with tarfile.open(fileobj=io.BytesIO(raw_payload), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    base = Path(member.name).name
                    if member.size > max_member_bytes:
                        raise ValueError("Backup member exceeds 100 MB safety limit.")
                    if base == "oci_bot.db":
                        f = tf.extractfile(member)
                        if f is not None:
                            db_data = f.read(max_member_bytes + 1)
                            if len(db_data) > max_member_bytes:
                                raise ValueError("Extracted database exceeds 100 MB safety limit.")
                    elif base == "app_settings.json":
                        f = tf.extractfile(member)
                        if f is not None:
                            raw_cfg = f.read(1024 * 1024 + 1)
                            if len(raw_cfg) > 1024 * 1024:
                                raise ValueError("Settings file exceeds 1 MB safety limit.")
                            settings_raw = raw_cfg.decode("utf-8", errors="replace")
            if not db_data and settings_raw is None:
                raise ValueError("Archive does not contain oci_bot.db or app_settings.json.")
            return db_data, settings_raw

        db_data, settings_raw = await asyncio.to_thread(_extract_sync)

        if db_data and self._db_path != ":memory:":
            with tempfile.TemporaryDirectory(prefix="teleoci_rst_") as tmpdir:
                tmp_db = Path(tmpdir) / "restore.db"
                tmp_db.write_bytes(db_data)
                chk_conn = sqlite3.connect(str(tmp_db))
                try:
                    row = chk_conn.execute("PRAGMA integrity_check;").fetchone()
                    if not row or str(row[0]).lower() != "ok":
                        raise ValueError("SQLite integrity check failed on backup file.")
                finally:
                    chk_conn.close()

                db_file = Path(self._db_path)
                db_file.parent.mkdir(parents=True, exist_ok=True)
                if db_file.exists():
                    shutil.copy2(str(db_file), f"{self._db_path}.pre_restore.bak")

                async with self._repo._write_lock:
                    import aiosqlite
                    async with aiosqlite.connect(str(tmp_db)) as src_conn:
                        await src_conn.backup(self._repo.conn)
                    await self._repo.conn.commit()

        return {
            "db_bytes": len(db_data),
            "has_settings": settings_raw is not None,
            "integrity": "ok",
        }

    def should_run_backup(
        self, target: BackupTarget, content_hash: str, now: datetime
    ) -> tuple[bool, str]:
        """Run every 1h if DB/config changed, or every 24h if unchanged."""
        if not target.enabled:
            return False, "disabled"
        if not target.last_backup_at:
            return True, "initial"
        last_dt = datetime.fromisoformat(target.last_backup_at)
        elapsed = (now - last_dt).total_seconds()
        if target.last_hash != content_hash and elapsed >= self.change_interval_seconds:
            return True, "changed"
        if elapsed >= self.unchanged_interval_seconds:
            return True, "periodic"
        return False, "skipped_unchanged"

    async def run_backup_cycle(
        self, *, force: bool = False, now: Optional[datetime] = None
    ) -> Dict[str, str]:
        """Evaluate all enabled backup targets, upload snapshots, and clean expired backups."""
        targets = await self._repo.list_backup_targets()
        if not targets and not self._telegram_recipients:
            return {}
        settings_rows = await self._repo.list_app_settings()
        bundle_bytes, content_hash = await asyncio.to_thread(
            self._create_snapshot_bundle, settings_rows
        )
        if self.encrypt_bundles:
            bundle_bytes = self._vault.encrypt_bytes(bundle_bytes, context_id=0)
        current_dt = now or datetime.now(timezone.utc)
        results: Dict[str, str] = {}

        async def _process(target: BackupTarget) -> None:
            should_run, reason = (
                (True, "manual")
                if force
                else self.should_run_backup(target, content_hash, current_dt)
            )
            if not should_run:
                results[target.name] = f"Skipped ({reason})"
                return

            try:
                secret_key = self._vault.decrypt(
                    target.encrypted_secret_key, target.secret_nonce, telegram_user_id=0
                )
                stamp = current_dt.strftime("%Y%m%d-%H%M%S")
                obj_key = f"{target.prefix}teleoci-{stamp}-{content_hash[:8]}.tar.gz"
                await self._s3.put_object(
                    endpoint_url=target.endpoint_url,
                    bucket=target.bucket,
                    region=target.region,
                    access_key_id=target.access_key_id,
                    secret_access_key=secret_key,
                    key=obj_key,
                    data=bundle_bytes,
                )
                deleted_count = await self._cleanup_old_objects(
                    target, secret_key, current_dt
                )
                target.last_hash = content_hash
                target.last_backup_at = current_dt.isoformat()
                target.last_status = f"OK ({reason}, pruned {deleted_count})"
                await self._repo.update_backup_target(target)
                results[target.name] = target.last_status
            except Exception as exc:
                target.last_status = f"ERROR: {exc}"
                await self._repo.update_backup_target(target)
                results[target.name] = target.last_status
                logger.warning("Backup target '%s' failed: %s", target.name, exc)

        if targets:
            await asyncio.gather(*(_process(t) for t in targets))

        if self._telegram_recipients and self._telegram_sender is not None:
            tg_should_run = force
            tg_reason = "manual" if force else "skipped_unchanged"
            if not tg_should_run:
                if self.last_tg_backup_at is None:
                    tg_should_run, tg_reason = True, "initial"
                else:
                    elapsed = (current_dt - self.last_tg_backup_at).total_seconds()
                    if (
                        self.last_tg_hash != content_hash
                        and elapsed >= self.change_interval_seconds
                    ):
                        tg_should_run, tg_reason = True, "changed"
                    elif elapsed >= self.unchanged_interval_seconds:
                        tg_should_run, tg_reason = True, "periodic"

            if tg_should_run:
                stamp = current_dt.strftime("%Y%m%d-%H%M%S")
                fname = f"teleoci-{stamp}-{content_hash[:8]}.tar.gz"
                caption = (
                    f"💾 TeleOCI Backup ({tg_reason})\n"
                    f"Hash: {content_hash[:12]} · "
                    f"{current_dt.astimezone(self._tz).strftime('%Y-%m-%d %H:%M %Z')}"
                )
                sent_ok = 0
                last_err: Optional[str] = None
                for uid in self._telegram_recipients:
                    try:
                        await self._telegram_sender(uid, bundle_bytes, fname, caption)
                        sent_ok += 1
                    except Exception as exc:
                        last_err = str(exc)
                        logger.warning("Telegram backup to %s failed: %s", uid, exc)
                if sent_ok > 0:
                    self.last_tg_hash = content_hash
                    self.last_tg_backup_at = current_dt
                    self.last_tg_status = (
                        f"OK ({tg_reason}, {sent_ok}/{len(self._telegram_recipients)})"
                    )
                else:
                    self.last_tg_status = f"ERROR: {last_err or 'Send failed'}"
                results["Telegram Admins"] = self.last_tg_status
            else:
                results["Telegram Admins"] = "Skipped (skipped_unchanged)"

        return results

    async def _cleanup_old_objects(
        self, target: BackupTarget, secret_key: str, current_dt: datetime
    ) -> int:
        cutoff = current_dt - timedelta(days=target.retention_days)
        objects = await self._s3.list_objects(
            endpoint_url=target.endpoint_url,
            bucket=target.bucket,
            region=target.region,
            access_key_id=target.access_key_id,
            secret_access_key=secret_key,
            prefix=target.prefix,
        )
        deleted = 0
        remaining = []
        for obj in objects:
            if not _is_bot_backup_key(obj.key):
                continue
            if obj.last_modified < cutoff:
                await self._s3.delete_object(
                    endpoint_url=target.endpoint_url,
                    bucket=target.bucket,
                    region=target.region,
                    access_key_id=target.access_key_id,
                    secret_access_key=secret_key,
                    key=obj.key,
                )
                deleted += 1
            else:
                remaining.append(obj)
        if target.keep_last_n > 0 and len(remaining) > target.keep_last_n:
            remaining.sort(key=lambda o: o.last_modified, reverse=True)
            for stale in remaining[target.keep_last_n :]:
                await self._s3.delete_object(
                    endpoint_url=target.endpoint_url,
                    bucket=target.bucket,
                    region=target.region,
                    access_key_id=target.access_key_id,
                    secret_access_key=secret_key,
                    key=stale.key,
                )
                deleted += 1
        return deleted

    async def _run_loop(self) -> None:
        while True:
            try:
                await self.run_backup_cycle(force=False)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("BackupScheduler loop error (continuing): %s", exc)
            await asyncio.sleep(self._check_interval)
