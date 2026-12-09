"""Application entrypoint wiring Clean Architecture dependencies and aiogram Dispatcher."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from aiogram import Bot, Dispatcher
from aiogram.types import BufferedInputFile

from oci_bot import __version__
from oci_bot.application.backup_service import BackupService, DynamicConfigService
from oci_bot.application.services import (
    AccountHealthMonitor,
    AccountService,
    ComputeService,
    InstanceEventWatcher,
    SniperEngine,
    SshKeyVaultService,
    VmOverloadMonitor,
    VmScheduleService,
)
from oci_bot.config import Settings
from oci_bot.domain.models import AlwaysFreePolicy, UserRole
from oci_bot.infrastructure.crypto.vault import AesGcmVault, RedactingLogFilter
from oci_bot.infrastructure.db.fsm_storage import SqliteFsmStorage
from oci_bot.infrastructure.db.repository import SqliteRepository
from oci_bot.infrastructure.monitoring.log_buffer import MemoryLogHandler
from oci_bot.infrastructure.monitoring.system_monitor import SystemMonitor
from oci_bot.infrastructure.oci.client import OciClientAdapter
from oci_bot.infrastructure.oci.console_runner import OciConsoleRunner
from oci_bot.infrastructure.ssh.session_manager import SshSessionManager
from oci_bot.presentation.menu import sync_banned_menu, sync_default_menu, sync_user_menu
from oci_bot.presentation.middlewares.rate_limit import RateLimitMiddleware, RuntimeState
from oci_bot.presentation.routers import accounts, admin, instances, keys, onboarding, sniper


def configure_logging(level: str) -> MemoryLogHandler:
    """Configure structured logging with mandatory secret redaction."""
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    redactor = RedactingLogFilter()
    mem_handler = MemoryLogHandler(maxlen=500)
    mem_handler.addFilter(redactor)
    logging.getLogger().addHandler(mem_handler)
    for handler in logging.getLogger().handlers:
        handler.addFilter(redactor)
    return mem_handler


async def run_bot() -> None:
    """Initialize dependencies, recover active sniper jobs, and start polling."""
    settings = Settings.from_env()
    memory_log_handler = configure_logging(settings.log_level)
    bot_started_at = time.monotonic()

    repo = SqliteRepository(settings.database_path)
    await repo.initialize()

    vault = AesGcmVault(settings.vault_master_key)
    oci_client = OciClientAdapter(max_concurrent_calls=settings.max_concurrent_oci_calls)
    account_service = AccountService(
        repo=repo,
        vault=vault,
        oci_client=oci_client,
        admin_ids=settings.admin_user_ids,
        default_max_accounts=settings.default_max_accounts_per_user,
        default_max_jobs=settings.default_max_jobs_per_user,
    )
    compute_service = ComputeService(accounts=account_service, oci_client=oci_client)
    ssh_manager = SshSessionManager(
        idle_timeout_seconds=900.0, command_timeout_seconds=900.0, repo=repo
    )
    oci_console = OciConsoleRunner(timeout_seconds=30.0)
    key_vault = SshKeyVaultService(repo=repo, vault=vault, admin_ids=settings.admin_user_ids)
    dynamic_config = DynamicConfigService(repo=repo, vault=vault, env_settings=settings)
    backup_service = BackupService(repo=repo, vault=vault, db_path=settings.database_path)
    sniper_engine = SniperEngine(
        repo=repo,
        accounts=account_service,
        oci_client=oci_client,
        min_retry_seconds=settings.hunt_min_retry_seconds,
        max_retry_seconds=settings.hunt_max_retry_seconds,
        report_interval_seconds=settings.hunt_report_interval_seconds,
        log_timezone=settings.log_timezone,
    )

    bot = Bot(token=settings.bot_token)

    async def notify_user(user_id: int, text: str) -> None:
        await bot.send_message(chat_id=user_id, text=text)

    sniper_engine.set_notifier(notify_user)

    async def send_tg_backup(
        chat_id: int, data: bytes, filename: str, caption: str
    ) -> None:
        await bot.send_document(
            chat_id=chat_id,
            document=BufferedInputFile(data, filename=filename),
            caption=caption,
        )

    backup_service.set_telegram_sender(send_tg_backup)
    event_watcher = InstanceEventWatcher(
        repo=repo,
        accounts=account_service,
        oci_client=oci_client,
        notifier=notify_user,
        webhook_url=settings.webhook_url,
        webhook_secret=settings.webhook_secret,
        poll_interval_seconds=settings.event_poll_interval_seconds,
    )
    health_monitor = AccountHealthMonitor(
        repo=repo,
        accounts=account_service,
        notifier=notify_user,
        admin_ids=settings.admin_user_ids,
    )
    vm_overload_monitor = VmOverloadMonitor(
        repo=repo,
        accounts=account_service,
        oci_client=oci_client,
        notifier=notify_user,
    )
    vm_schedule_service = VmScheduleService(
        repo=repo,
        accounts=account_service,
        oci_client=oci_client,
        notifier=notify_user,
        log_timezone=settings.log_timezone,
    )
    system_monitor = SystemMonitor(
        admin_ids=settings.admin_user_ids,
        notifier=notify_user,
        disk_path=settings.alert_disk_path,
        cpu_threshold=settings.alert_cpu_threshold,
        memory_threshold=settings.alert_mem_threshold,
        disk_threshold=settings.alert_disk_threshold,
        check_interval_seconds=settings.alert_interval_seconds,
        cooldown_seconds=settings.alert_cooldown_seconds,
    )

    dp = Dispatcher(storage=SqliteFsmStorage(repo))
    runtime_state = RuntimeState(repo=repo)
    rate_mw = RateLimitMiddleware(
        cooldown_seconds=settings.rate_limit_seconds,
        repo=repo,
        admin_ids=settings.admin_user_ids,
        runtime_state=runtime_state,
        dynamic_config=dynamic_config,
    )
    dp.message.middleware(rate_mw)
    dp.callback_query.middleware(rate_mw)
    dp.include_router(onboarding.router)
    dp.include_router(accounts.router)
    dp.include_router(instances.router)
    dp.include_router(sniper.router)
    dp.include_router(keys.router)
    dp.include_router(admin.router)
    dp.include_router(onboarding.fallback_router)

    await account_service.sync_plans_cache()

    for super_id in settings.admin_user_ids:
        await account_service.ensure_user(super_id, None)
        await repo.set_user_role(super_id, UserRole.ADMIN)
        await repo.set_user_banned(super_id, False)

    await sync_default_menu(bot)
    staff_roles: dict[int, UserRole] = {uid: UserRole.ADMIN for uid in settings.admin_user_ids}
    for staff_user in await repo.list_staff_users():
        if staff_user.telegram_user_id not in staff_roles:
            if staff_user.is_banned:
                await sync_banned_menu(bot, staff_user.telegram_user_id)
                continue
            staff_roles[staff_user.telegram_user_id] = (
                UserRole.ADMIN if staff_user.is_admin else staff_user.role
            )
    for uid, role in staff_roles.items():
        await sync_user_menu(bot, uid, role)
    resumed = await sniper_engine.resume_pending_jobs()
    logging.getLogger(__name__).info("Resumed %d pending sniper job(s).", resumed)
    def _safe_float(cfg: dict[str, str], key: str, default: float) -> float:
        try:
            return float(cfg.get(key, default))
        except (TypeError, ValueError):
            logging.getLogger(__name__).warning("Invalid float for %s, using %s", key, default)
            return default

    def apply_dynamic_config(cfg: dict[str, str]) -> None:
        sniper_engine.set_default_intervals(
            _safe_float(cfg, "hunt_min_retry_seconds", 110.0),
            _safe_float(cfg, "hunt_max_retry_seconds", 125.0),
        )
        system_monitor.set_thresholds(
            _safe_float(cfg, "alert_cpu_threshold", 75.0),
            _safe_float(cfg, "alert_mem_threshold", 75.0),
            _safe_float(cfg, "alert_disk_threshold", 75.0),
        )
        runtime_state.maintenance_mode = cfg.get("maintenance_mode", "0") == "1"
        runtime_state.auto_delete_user_messages = cfg.get("auto_delete_user_messages", "0") == "1"
        ssh_manager.set_timeouts(
            _safe_float(cfg, "ssh_idle_timeout_seconds", 900.0),
            _safe_float(cfg, "ssh_command_timeout_seconds", 900.0),
        )
        tz_name = cfg.get("log_timezone", "Asia/Ho_Chi_Minh")
        try:
            ZoneInfo(tz_name)
        except Exception:
            tz_name = "Asia/Ho_Chi_Minh"
        sniper_engine.set_default_timezone(tz_name)
        memory_log_handler.set_timezone(tz_name)
        backup_service.set_timezone(tz_name)
        vm_schedule_service.set_timezone(tz_name)
        vm_overload_monitor.set_thresholds(
            _safe_float(cfg, "vm_overload_cpu_threshold", 75.0),
            _safe_float(cfg, "vm_overload_mem_threshold", 75.0),
        )
        backup_service.set_intervals(
            _safe_float(cfg, "backup_change_interval_seconds", 3600.0),
            _safe_float(cfg, "backup_unchanged_interval_seconds", 86400.0),
        )
        raw_tg_ids = cfg.get("backup_telegram_recipients", "")
        tg_ids = [
            int(x.strip())
            for x in raw_tg_ids.split(",")
            if x.strip().isdigit()
        ]
        backup_service.set_telegram_recipients(tg_ids)
        backup_service.encrypt_bundles = cfg.get("backup_encrypt_bundles", "1") == "1"
        AlwaysFreePolicy.set_limits(
            max_a1_ocpus=_safe_float(cfg, "always_free_max_a1_ocpus", 2.0),
            max_a1_memory_gb=_safe_float(cfg, "always_free_max_a1_memory_gb", 12.0),
            max_boot_volume_gb=int(_safe_float(cfg, "always_free_max_boot_volume_gb", 200.0)),
        )

    dynamic_config.register_reload_hook(apply_dynamic_config)
    await dynamic_config.load()
    try:
        raw_workers = float(dynamic_config.get("oci_threadpool_workers", "32.0") or 32.0)
    except (TypeError, ValueError):
        raw_workers = 32.0
    pool_workers = max(4, min(256, int(raw_workers)))
    io_executor = ThreadPoolExecutor(max_workers=pool_workers, thread_name_prefix="oci-io")
    asyncio.get_running_loop().set_default_executor(io_executor)
    try:
        if not dynamic_config.get("bot_name", "").strip():
            tg_name = (await bot.get_my_name()).name.strip()
            if tg_name:
                await dynamic_config.set_setting("bot_name", tg_name)
        if not dynamic_config.get("bot_description", "").strip():
            tg_desc = (await bot.get_my_description()).description.strip()
            if tg_desc:
                await dynamic_config.set_setting("bot_description", tg_desc)
        if not dynamic_config.get("bot_short_description", "").strip():
            tg_short = (await bot.get_my_short_description()).short_description.strip()
            if tg_short:
                await dynamic_config.set_setting("bot_short_description", tg_short)
    except Exception as exc:
        logging.getLogger(__name__).debug("Bot profile initial sync skipped: %s", exc)
    tz_lbl = dynamic_config.get("log_timezone", "Asia/Ho_Chi_Minh")
    try:
        now_str = datetime.now(ZoneInfo(tz_lbl)).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        now_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    reboot_msg = (
        f"🔄 Host Server / Bot Started (v{__version__})\n"
        f"• Host: {socket.gethostname()}\n"
        f"• Time ({tz_lbl}): {now_str}\n"
        f"• Resumed Sniper Jobs: {resumed}"
    )
    for super_id in settings.admin_user_ids:
        try:
            await notify_user(super_id, reboot_msg)
        except Exception as exc:
            logging.getLogger(__name__).warning("Startup notice failed for %s: %s", super_id, exc)
    event_watcher.start()
    system_monitor.start()
    backup_service.start()
    health_monitor.start()
    vm_schedule_service.start()
    vm_overload_monitor.start()

    try:
        await dp.start_polling(
            bot,
            account_service=account_service,
            compute_service=compute_service,
            sniper_engine=sniper_engine,
            ssh_manager=ssh_manager,
            key_vault=key_vault,
            repo=repo,
            admin_ids=settings.admin_user_ids,
            system_monitor=system_monitor,
            runtime_state=runtime_state,
            dynamic_config=dynamic_config,
            backup_service=backup_service,
            memory_log_handler=memory_log_handler,
            oci_console=oci_console,
            bot_started_at=bot_started_at,
            vm_schedule_service=vm_schedule_service,
            health_monitor=health_monitor,
        )
    finally:
        await vm_overload_monitor.stop()
        await vm_schedule_service.stop()
        await health_monitor.stop()
        await backup_service.stop()
        await system_monitor.stop()
        await event_watcher.stop()
        await sniper_engine.shutdown()
        await repo.close()
        await bot.session.close()
        io_executor.shutdown(wait=False)


def main() -> None:
    """CLI entrypoint."""
    asyncio.run(run_bot())


if __name__ == "__main__":
    main()
