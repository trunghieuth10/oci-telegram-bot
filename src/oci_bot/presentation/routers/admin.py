"""Interactive Admin Control Panel (/admin), user management, software config, and /upgrade."""

from __future__ import annotations

import asyncio
import html
import io
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import FrozenSet
from zoneinfo import ZoneInfo

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BotCommandScopeChat,
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from oci_bot import __version__
from oci_bot.application.backup_service import (
    EDITABLE_SETTING_KEYS,
    BackupService,
    DynamicConfigService,
)
from oci_bot.application.services import AccountService, SniperEngine, SshKeyVaultService
from oci_bot.domain.models import PlanConfig, TierPolicy, User, UserRole, UserTier, chunk_log_lines
from oci_bot.infrastructure.backup.s3_client import parse_s3_endpoint
from oci_bot.infrastructure.db.repository import SqliteRepository
from oci_bot.infrastructure.monitoring.log_buffer import MemoryLogHandler
from oci_bot.infrastructure.monitoring.system_monitor import SystemMonitor
from oci_bot.infrastructure.oci.console_runner import OciConsoleRunner
from oci_bot.infrastructure.ssh.session_manager import SshSessionManager
from oci_bot.presentation.keyboards.inline import (
    build_log_keyboard,
    build_timezone_keyboard,
)
from oci_bot.presentation.menu import (
    REPLY_KEYBOARD_CATALOG,
    REPLY_KEYBOARD_VALID_KEYS,
    build_reply_keyboard,
    get_bot_identity,
    get_enabled_reply_keys,
    sync_banned_menu,
    sync_user_menu,
)
from oci_bot.presentation.middlewares.rate_limit import RuntimeState, send_single_panel

router = Router(name="admin")


class AdminStates(StatesGroup):
    """FSM states for interactive broadcast message entry."""

    waiting_broadcast_text = State()
    waiting_custom_days = State()
    waiting_user_upgrade_days = State()
    waiting_unban_reason = State()
    plan_waiting_new = State()
    plan_waiting_edit = State()
    waiting_user_search = State()
    bk_waiting_restore_file = State()
    waiting_setting_value = State()
    bk_waiting_name = State()
    bk_waiting_endpoint = State()
    bk_waiting_bucket = State()
    bk_waiting_region = State()
    bk_waiting_prefix = State()
    bk_waiting_access_key = State()
    bk_waiting_secret_key = State()
    bk_waiting_retention = State()
    bk_waiting_custom_intervals = State()
    waiting_custom_timezone = State()
    waiting_custom_ssh_timeout = State()
    oci_console_active = State()
    waiting_syslog_lines = State()
    waiting_bot_name = State()
    waiting_bot_desc = State()
    waiting_bot_short_desc = State()
    bk_waiting_keep_n = State()


def _is_admin(user_id: int, admin_ids: FrozenSet[int]) -> bool:
    return user_id in admin_ids


async def _enforce_user_ban(
    target_id: int,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
    backup_service: BackupService,
    dynamic_config: DynamicConfigService,
    bot: object | None,
) -> None:
    await sniper_engine.pause_all_user_jobs(target_id)
    ssh_manager.clear_user_data(target_id)
    key_vault.lock_vault(target_id)
    tg_recips = backup_service.get_telegram_recipients()
    if target_id in tg_recips:
        await dynamic_config.set_setting(
            "backup_telegram_recipients",
            ",".join(str(x) for x in tg_recips if x != target_id),
        )
    if bot is not None:
        await sync_banned_menu(bot, target_id)  # type: ignore[arg-type]


async def _get_staff_role(
    user_id: int, admin_ids: FrozenSet[int], repo: SqliteRepository
) -> UserRole | None:
    if user_id in admin_ids:
        return UserRole.ADMIN
    db_user = await repo.get_user(user_id)
    if db_user is None:
        return None
    if db_user.is_admin or db_user.role == UserRole.ADMIN:
        return UserRole.ADMIN
    if db_user.role == UserRole.MODERATOR:
        return UserRole.MODERATOR
    return None


async def _check_staff_target_permission(
    actor_id: int,
    actor_role: UserRole,
    target_id: int,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    *,
    allow_self: bool = False,
) -> tuple[bool, str]:
    """Enforce strict RBAC hierarchy: SuperAdmin > Admin > Moderator > User."""
    actor_is_superadmin = actor_id in admin_ids
    target_is_superadmin = target_id in admin_ids

    if target_id == actor_id and not allow_self:
        return False, "⛔ You cannot modify your own account, role, ban status, or plan."
    if target_is_superadmin and not (allow_self and target_id == actor_id):
        return False, "⛔ Cannot ban or modify a SuperAdmin."

    target_user = await repo.get_user(target_id)
    target_role = (
        UserRole.ADMIN
        if target_user is not None and (
            target_user.is_admin or target_user.role == UserRole.ADMIN
        )
        else (target_user.role if target_user is not None else UserRole.USER)
    )

    if actor_is_superadmin:
        return True, ""

    if actor_role == UserRole.ADMIN:
        if target_role == UserRole.ADMIN:
            return False, "⛔ Only a SuperAdmin can modify another Admin."
        return True, ""

    if actor_role == UserRole.MODERATOR:
        if target_role in (UserRole.ADMIN, UserRole.MODERATOR):
            return (
                False,
                "⛔ Moderators can only manage regular users (not Admins or Moderators).",
            )
        return True, ""

    return False, "⛔ Insufficient permissions."


def _fmt_tz(dt_or_str: datetime | str | None, tz_name: str = "Asia/Ho_Chi_Minh") -> str:
    if dt_or_str is None:
        return "Never"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = timezone.utc  # type: ignore[assignment]
    if isinstance(dt_or_str, str):
        raw = dt_or_str.strip()
        if not raw:
            return "Never"
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return raw
    else:
        dt = dt_or_str
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z")


def _progress_bar(percent: float, width: int = 10) -> str:
    clamped = max(0.0, min(100.0, percent))
    filled = round((clamped / 100.0) * width)
    badge = "🔴" if clamped >= 85 else ("🟡" if clamped >= 65 else "🟢")
    return f"{badge} <code>[{'█' * filled}{'░' * (width - filled)}]</code> <b>{clamped:.1f}%</b>"


async def _record_audit(
    repo: SqliteRepository,
    actor_id: int,
    actor_username: str | None,
    actor_role: UserRole,
    action: str,
    target: str,
    details: str = "",
) -> None:
    try:
        await repo.add_audit_log(
            actor_user_id=actor_id,
            actor_username=actor_username,
            actor_role=actor_role.value,
            action=action,
            target=target,
            details=details,
        )
    except Exception as exc:
        logging.getLogger(__name__).warning("Audit log write failed: %s", exc)


def _build_admin_home_keyboard(
    user_count: int, maint_on: bool, is_full_admin: bool = True
) -> InlineKeyboardMarkup:
    maint_label = "🚧 Maintenance: ON" if maint_on else "🟢 Maintenance: OFF"
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=f"👥 Manage Users ({user_count})", callback_data="adm:users:0"
            ),
            InlineKeyboardButton(text="📊 System & Jobs", callback_data="adm:stats"),
        ]
    ]
    if is_full_admin:
        rows.append(
            [
                InlineKeyboardButton(text="⚙️ Software Config", callback_data="adm:cfg"),
                InlineKeyboardButton(text=maint_label, callback_data="adm:maint"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(text="💾 Backups (S3/R2/TG)", callback_data="adm:backups"),
                InlineKeyboardButton(text="📢 Broadcast", callback_data="adm:broadcast_ask"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(text="💎 Manage Plans", callback_data="adm:plans"),
                InlineKeyboardButton(text="🖥️ OCI Console", callback_data="adm:ociconsole"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(text="📋 Audit Logs", callback_data="adm:audit:0"),
                InlineKeyboardButton(text="📈 Sniper Analytics", callback_data="adm:analytics"),
                InlineKeyboardButton(text="🔄 Refresh", callback_data="adm:home"),
            ]
        )
    else:
        rows.append(
            [
                InlineKeyboardButton(text="📋 Audit Logs", callback_data="adm:audit:0"),
                InlineKeyboardButton(text="📢 Broadcast", callback_data="adm:broadcast_ask"),
            ]
        )
        rows.append([InlineKeyboardButton(text="🔄 Refresh", callback_data="adm:home")])
    rows.append([InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _build_user_detail_keyboard(
    target: User,
    viewer_is_full_admin: bool = True,
    env_admin_ids: FrozenSet[int] = frozenset(),
    plans: list[PlanConfig] | None = None,
    viewer_is_superadmin: bool = False,
    viewer_id: int | None = None,
) -> InlineKeyboardMarkup:
    uid = target.telegram_user_id
    cur_role = UserRole.ADMIN if target.is_admin else target.role
    target_is_superadmin = uid in env_admin_ids
    is_self = viewer_id is not None and viewer_id == uid

    if viewer_is_superadmin:
        can_manage_target = not target_is_superadmin
        can_manage_plan = (not target_is_superadmin) or is_self
    elif viewer_is_full_admin:
        can_manage_target = (
            (not target_is_superadmin) and (cur_role != UserRole.ADMIN) and (not is_self)
        )
        can_manage_plan = can_manage_target
    else:
        can_manage_target = (
            (not target_is_superadmin) and (cur_role == UserRole.USER) and (not is_self)
        )
        can_manage_plan = can_manage_target

    ban_btn = (
        InlineKeyboardButton(text="✅ Unban User", callback_data=f"adm:ban:{uid}:0")
        if target.is_banned
        else InlineKeyboardButton(text="🚫 Ban User", callback_data=f"adm:ban:{uid}:1")
    )
    rows: list[list[InlineKeyboardButton]] = []
    if can_manage_plan:
        plan_btns: list[InlineKeyboardButton] = []
        if plans:
            for pl in plans:
                if pl.name == "UNLIMITED" and not viewer_is_superadmin:
                    continue
                if pl.name == "FREE":
                    plan_btns.append(
                        InlineKeyboardButton(
                            text=f"Set {pl.display_name}",
                            callback_data=f"adm:settier:{uid}:FREE:0",
                        )
                    )
                else:
                    plan_btns.append(
                        InlineKeyboardButton(
                            text=f"Set {pl.display_name}...",
                            callback_data=f"adm:dur:{uid}:{pl.name}",
                        )
                    )
        else:
            plan_btns = [
                InlineKeyboardButton(text="🆓 Set FREE", callback_data=f"adm:settier:{uid}:FREE:0"),
                InlineKeyboardButton(text="🚀 Set PRO...", callback_data=f"adm:dur:{uid}:PRO"),
                InlineKeyboardButton(text="👑 Set VIP...", callback_data=f"adm:dur:{uid}:VIP"),
            ]
        rows.extend(plan_btns[i : i + 3] for i in range(0, len(plan_btns), 3))

    if viewer_is_full_admin and can_manage_target:
        role_row = [
            InlineKeyboardButton(
                text=f"👤 User{' ✓' if cur_role == UserRole.USER else ''}",
                callback_data=f"adm:role:{uid}:USER",
            ),
            InlineKeyboardButton(
                text=f"🛡️ Mod{' ✓' if cur_role == UserRole.MODERATOR else ''}",
                callback_data=f"adm:role:{uid}:MODERATOR",
            ),
        ]
        if viewer_is_superadmin:
            role_row.append(
                InlineKeyboardButton(
                    text=f"👑 Admin{' ✓' if cur_role == UserRole.ADMIN else ''}",
                    callback_data=f"adm:role:{uid}:ADMIN",
                )
            )
        rows.append(role_row)
    if can_manage_target:
        if viewer_is_full_admin:
            rows.append(
                [
                    ban_btn,
                    InlineKeyboardButton(text="🗑️ Delete User", callback_data=f"adm:deluser:{uid}"),
                ]
            )
        else:
            rows.append([ban_btn])
    rows.append(
        [
            InlineKeyboardButton(text="🔄 Refresh", callback_data=f"adm:user:{uid}"),
            InlineKeyboardButton(text="⬅️ Back to Users", callback_data="adm:users:0"),
        ]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)



def _build_duration_keyboard(uid: int, tier_str: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="📅 7 Days", callback_data=f"adm:settier:{uid}:{tier_str}:7"
                ),
                InlineKeyboardButton(
                    text="📅 30 Days", callback_data=f"adm:settier:{uid}:{tier_str}:30"
                ),
                InlineKeyboardButton(
                    text="🗓️ 180 Days", callback_data=f"adm:settier:{uid}:{tier_str}:180"
                ),
            ],
            [
                InlineKeyboardButton(
                    text="🗓️ 1 Year", callback_data=f"adm:settier:{uid}:{tier_str}:365"
                ),
                InlineKeyboardButton(
                    text="🗓️ 2 Years", callback_data=f"adm:settier:{uid}:{tier_str}:730"
                ),
                InlineKeyboardButton(
                    text="🗓️ 3 Years", callback_data=f"adm:settier:{uid}:{tier_str}:1095"
                ),
            ],
            [
                InlineKeyboardButton(
                    text="♾️ Lifetime", callback_data=f"adm:settier:{uid}:{tier_str}:0"
                ),
                InlineKeyboardButton(
                    text="⌨️ Custom Days", callback_data=f"adm:customdays:{uid}:{tier_str}"
                ),
            ],
            [InlineKeyboardButton(text="⬅️ Back to User", callback_data=f"adm:user:{uid}")],
        ]
    )


async def _render_all_settings_page(
    dynamic_config: DynamicConfigService, page: int = 0
) -> tuple[str, InlineKeyboardMarkup]:
    sources = await dynamic_config.get_sources_map()
    defaults = dynamic_config._env_defaults()
    keys = list(EDITABLE_SETTING_KEYS)
    page_size = 8
    total_pages = max(1, (len(keys) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    chunk = keys[page * page_size : (page + 1) * page_size]

    def _mask(k: str, v: str) -> str:
        if k == "webhook_secret":
            return "***" if v else "(empty)"
        if not v:
            return "(empty)"
        return v if len(v) <= 28 else f"{v[:25]}..."

    lines = [
        f"⚙️ <b>All Runtime Settings</b> (Page {page + 1}/{total_pages})",
        "<i>Compare Current vs Default (.env) · 🟢 DB = overridden</i>",
        "",
    ]
    rows: list[list[InlineKeyboardButton]] = []
    for idx, k in enumerate(chunk, start=page * page_size + 1):
        cur = dynamic_config.get(k, "")
        dflt = defaults.get(k, "")
        src = sources.get(k, ".env")
        src_badge = "🟢 DB" if src == "DB" else "⚪ Default"
        cur_disp = html.escape(_mask(k, cur))
        def_disp = html.escape(_mask(k, dflt))
        lines.append(
            f"{idx}. <b>{html.escape(k)}</b> [{src_badge}]\n"
            f"   • Current: <code>{cur_disp}</code> | Default: <code>{def_disp}</code>"
        )
        short_k = k.replace("_seconds", "").replace("always_free_", "af_")
        btn_val = _mask(k, cur)
        if len(btn_val) > 12:
            btn_val = f"{btn_val[:10]}.."
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"✏️ {short_k} = {btn_val}",
                    callback_data=f"adm:cfg_edit:{k}",
                )
            ]
        )

    nav: list[InlineKeyboardButton] = []
    if page > 0:
        nav.append(
            InlineKeyboardButton(text="◀️ Prev", callback_data=f"adm:cfg_pick:{page - 1}")
        )
    if page + 1 < total_pages:
        nav.append(
            InlineKeyboardButton(text="Next ▶️", callback_data=f"adm:cfg_pick:{page + 1}")
        )
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton(text="⬅️ Back to Config", callback_data="adm:cfg")])
    return "\n".join(lines), InlineKeyboardMarkup(inline_keyboard=rows)


def _build_software_config_keyboard(
    sniper_engine: SniperEngine,
    system_monitor: SystemMonitor,
    auto_delete_user_msgs: bool = False,
) -> InlineKeyboardMarkup:
    min_s, max_s = sniper_engine.get_default_intervals()
    cpu_t, mem_t, disk_t = system_monitor.get_thresholds()
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"⚡ 30-60s{' ✓' if int(min_s) == 30 else ''}",
                    callback_data="adm:setint:30:60",
                ),
                InlineKeyboardButton(
                    text=f"🛡️ 60-95s{' ✓' if int(min_s) == 60 else ''}",
                    callback_data="adm:setint:60:95",
                ),
            ],
            [
                InlineKeyboardButton(
                    text=f"🐢 95-120s{' ✓' if int(min_s) == 95 else ''}",
                    callback_data="adm:setint:95:120",
                ),
                InlineKeyboardButton(
                    text=f"🦥 110-125s{' ✓' if int(min_s) == 110 else ''}",
                    callback_data="adm:setint:110:125",
                ),
            ],
            [
                InlineKeyboardButton(
                    text=f"🔔 Alerts 75%{' ✓' if int(cpu_t) == 75 else ''}",
                    callback_data="adm:setalert:75",
                ),
                InlineKeyboardButton(
                    text=f"🔔 Alerts 85%{' ✓' if int(cpu_t) == 85 else ''}",
                    callback_data="adm:setalert:85",
                ),
                InlineKeyboardButton(
                    text=f"🔔 Alerts 95%{' ✓' if int(cpu_t) == 95 else ''}",
                    callback_data="adm:setalert:95",
                ),
            ],
            [
                InlineKeyboardButton(text="🌐 Log Timezone", callback_data="adm:tzmenu"),
                InlineKeyboardButton(text="⏱️ SSH Timeout", callback_data="adm:sshmenu"),
            ],
            [
                InlineKeyboardButton(text="⌨️ Quick Menu Buttons", callback_data="adm:rkmenu"),
                InlineKeyboardButton(
                    text=f"🧹 Auto-Del User Msgs: {'ON' if auto_delete_user_msgs else 'OFF'}",
                    callback_data="adm:autodel",
                ),
            ],
            [
                InlineKeyboardButton(text="🤖 Bot Name & Desc", callback_data="adm:botprofile"),
            ],
            [
                InlineKeyboardButton(text="✏️ Edit Any Setting", callback_data="adm:cfg_pick"),
                InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home"),
            ],
        ]
    )


def _render_reply_keyboard_settings(
    dynamic_config: DynamicConfigService, notice: str = ""
) -> tuple[str, InlineKeyboardMarkup]:
    enabled = dynamic_config.get("reply_keyboard_enabled", "1") == "1"
    active_keys = get_enabled_reply_keys(dynamic_config)
    rows: list[list[InlineKeyboardButton]] = []
    buf: list[InlineKeyboardButton] = []
    for key, label, _cmd, min_role in REPLY_KEYBOARD_CATALOG:
        is_on = key in active_keys
        role_tag = " [Staff]" if min_role != UserRole.USER else ""
        buf.append(
            InlineKeyboardButton(
                text=f"{'✅' if is_on else '❌'} {label}{role_tag}",
                callback_data=f"adm:rktog:{key}",
            )
        )
        if len(buf) == 2:
            rows.append(buf)
            buf = []
    if buf:
        rows.append(buf)
    rows.append(
        [
            InlineKeyboardButton(
                text="🔴 Disable Keyboard" if enabled else "🟢 Enable Keyboard",
                callback_data="adm:rkonoff",
            ),
            InlineKeyboardButton(text="🔄 Apply to My Chat", callback_data="adm:rkpush"),
        ]
    )
    rows.append(
        [
            InlineKeyboardButton(text="✅ Select All", callback_data="adm:rkall"),
            InlineKeyboardButton(text="🗑 Clear All", callback_data="adm:rknone"),
        ]
    )
    rows.append([InlineKeyboardButton(text="⬅️ Back to Config", callback_data="adm:cfg")])
    header = f"{notice}\n\n" if notice else ""
    text = (
        f"{header}<b>⌨️ Quick Menu (Reply Keyboard) Settings</b>\n"
        f"• Status: {'🟢 Enabled' if enabled else '🔴 Disabled'}\n"
        f"• Active Buttons: <b>{len(active_keys)}/{len(REPLY_KEYBOARD_CATALOG)}</b>\n\n"
        "<i>Buttons tagged [Staff] are only shown to Moderators &amp; Admins. "
        "Tap any button below to toggle visibility:</i>"
    )
    return text, InlineKeyboardMarkup(inline_keyboard=rows)


async def _render_user_detail(
    target: User,
    repo: SqliteRepository,
    viewer_is_full_admin: bool,
    env_admin_ids: FrozenSet[int],
    notice: str = "",
    viewer_is_superadmin: bool = False,
    viewer_id: int | None = None,
) -> tuple[str, InlineKeyboardMarkup]:
    accounts = await repo.list_accounts(target.telegram_user_id)
    active_jobs = await repo.count_active_jobs(target.telegram_user_id)
    plans = await repo.list_plans()
    cur_role = UserRole.ADMIN if target.is_admin else target.role
    target_is_super = target.telegram_user_id in env_admin_ids
    eff_ent = TierPolicy.for_user(target, is_superadmin=target_is_super)
    plan_label = eff_ent.plan_name
    exp_label = "Never" if target_is_super else (target.tier_expires_at or "N/A")
    header = f"{notice}\n\n" if notice else ""
    text = (
        f"{header}"
        f"<b>User Management</b>\n"
        f"• ID: <code>{target.telegram_user_id}</code>\n"
        f"• Username: @{html.escape(target.username or 'N/A')}\n"
        f"• Role: <b>{cur_role.value}</b>\n"
        f"• Plan: <b>{html.escape(plan_label)}</b> "
        f"(Expires: {exp_label})\n"
        f"• Quotas: {len(accounts)}/{eff_ent.max_accounts} accounts · "
        f"{active_jobs}/{eff_ent.max_concurrent_jobs} active jobs\n"
        f"• Status: {'🚫 BANNED' if target.is_banned else '🟢 Active'}"
    )
    kb = _build_user_detail_keyboard(
        target,
        viewer_is_full_admin=viewer_is_full_admin,
        env_admin_ids=env_admin_ids,
        plans=plans,
        viewer_is_superadmin=viewer_is_superadmin,
        viewer_id=viewer_id,
    )
    return text, kb


async def _render_plans_menu(
    account_service: AccountService, notice: str = ""
) -> tuple[str, InlineKeyboardMarkup]:
    plans = await account_service.list_plans()
    rows: list[list[InlineKeyboardButton]] = []
    for pl in plans:
        ssh_i = "🔐" if pl.allow_ssh_terminal else "🚫"
        kv_i = "🔑" if pl.allow_key_vault else "🚫"
        rows.append(
            [
                InlineKeyboardButton(
                    text=(
                        f"{pl.display_name} · {pl.max_accounts}acc/{pl.max_concurrent_jobs}jobs "
                        f"{ssh_i}{kv_i}"
                    ),
                    callback_data=f"adm:plan_view:{pl.name}",
                )
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(text="➕ Add New Plan", callback_data="adm:plan_add"),
            InlineKeyboardButton(text="⬅️ Back to Admin", callback_data="adm:home"),
        ]
    )
    head = f"{notice}\n\n" if notice else ""
    text = (
        f"{head}<b>💎 Subscription Plans &amp; Quotas ({len(plans)})</b>\n"
        "Tap any plan below to configure quotas, features, or delete it:"
    )
    return text, InlineKeyboardMarkup(inline_keyboard=rows)


def _render_plan_detail(pl: PlanConfig, notice: str = "") -> tuple[str, InlineKeyboardMarkup]:
    head = f"{notice}\n\n" if notice else ""
    text = (
        f"{head}<b>Plan Details: {html.escape(pl.display_name)}</b>\n"
        f"• Code: <code>{html.escape(pl.name)}</code>\n"
        f"• Max OCI Accounts: <b>{pl.max_accounts}</b>\n"
        f"• Max Concurrent Jobs: <b>{pl.max_concurrent_jobs}</b>\n"
        f"• Min Hunt Interval: <b>{pl.min_hunt_interval_seconds}s</b> "
        "(0 = global default)\n"
        f"• SSH Terminal: <b>{'✅ Enabled' if pl.allow_ssh_terminal else '❌ Disabled'}</b>\n"
        f"• SSH Key Vault: <b>{'✅ Enabled' if pl.allow_key_vault else '❌ Disabled'}</b>"
    )
    rows = [
        [
            InlineKeyboardButton(
                text="👥 Accounts Quota", callback_data=f"adm:plan_edit:{pl.name}:acc"
            ),
            InlineKeyboardButton(
                text="🎯 Max Jobs Quota", callback_data=f"adm:plan_edit:{pl.name}:jobs"
            ),
        ],
        [
            InlineKeyboardButton(
                text=f"🔐 SSH: {'ON' if pl.allow_ssh_terminal else 'OFF'}",
                callback_data=f"adm:plan_toggle:{pl.name}:ssh",
            ),
            InlineKeyboardButton(
                text=f"🔑 Vault: {'ON' if pl.allow_key_vault else 'OFF'}",
                callback_data=f"adm:plan_toggle:{pl.name}:vault",
            ),
        ],
        [
            InlineKeyboardButton(
                text="⏱️ Min Hunt Interval", callback_data=f"adm:plan_edit:{pl.name}:interval"
            ),
            InlineKeyboardButton(
                text="✏️ Edit Display Name", callback_data=f"adm:plan_edit:{pl.name}:label"
            ),
        ],
    ]
    if pl.name != "FREE":
        rows.append(
            [
                InlineKeyboardButton(
                    text="🗑️ Delete Plan", callback_data=f"adm:plan_del:{pl.name}"
                )
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(
                text="🔄 Refresh", callback_data=f"adm:plan_view:{pl.name}"
            ),
            InlineKeyboardButton(text="⬅️ Back to Plans", callback_data="adm:plans"),
        ]
    )
    return text, InlineKeyboardMarkup(inline_keyboard=rows)


async def _render_admin_home(
    repo: SqliteRepository,
    system_monitor: SystemMonitor,
    runtime_state: RuntimeState,
    is_full_admin: bool = True,
    bot_name: str = "TeleOCI Bot",
) -> tuple[str, InlineKeyboardMarkup]:
    stats = await repo.get_system_stats()
    metrics = system_monitor.collect_metrics()
    maint = "ON (Non-admins blocked)" if runtime_state.maintenance_mode else "OFF"
    title = (
        f"{html.escape(bot_name)} Admin &amp; Software Management"
        if is_full_admin
        else f"{html.escape(bot_name)} Moderator Panel"
    )
    text = (
        f"<b>{title}</b> (v{__version__})\n"
        f"• Users: {stats['users']} | OCI Accounts: {stats['accounts']}\n"
        f"• Active Jobs: {stats['active_jobs']} | Succeeded: {stats['succeeded_jobs']}\n"
        f"• Host: CPU {metrics.cpu_percent:.1f}% | RAM {metrics.memory_percent:.1f}% | "
        f"Disk {metrics.disk_percent:.1f}%\n"
        f"• Maintenance Mode: <b>{maint}</b>"
    )
    return text, _build_admin_home_keyboard(
        stats["users"], runtime_state.maintenance_mode, is_full_admin=is_full_admin
    )


_UPGRADE_REQ_COOLDOWN: dict[int, float] = {}


def _prune_upgrade_cooldowns(now_ts: float) -> None:
    stale = [uid for uid, ts in _UPGRADE_REQ_COOLDOWN.items() if now_ts - ts > 300.0]
    for uid in stale:
        _UPGRADE_REQ_COOLDOWN.pop(uid, None)


async def _resolve_requestable_plans(account_service: AccountService) -> set[str]:
    plans = await account_service.list_plans()
    return {
        p.name.upper()
        for p in plans
        if p.name.upper() not in ("FREE", "UNLIMITED")
        and not p.name.upper().startswith("SUPERADMIN")
    }


async def _upgrade_home_text_kb(
    tier_value: str, account_service: AccountService
) -> tuple[str, InlineKeyboardMarkup]:
    plans = await account_service.list_plans()
    lines = [f"<b>Your Current Plan: {html.escape(tier_value)}</b>\n"]
    pick_btns: list[InlineKeyboardButton] = []
    for pl in plans:
        if pl.name.upper() == "UNLIMITED":
            continue
        ssh_txt = "✅ SSH Terminal" if pl.allow_ssh_terminal else "❌ No SSH"
        kv_txt = "✅ /vault" if pl.allow_key_vault else "❌ No /vault"
        int_txt = (
            f" · ⏱️ Min Hunt: {pl.min_hunt_interval_seconds}s"
            if pl.min_hunt_interval_seconds > 0
            else " · ⚡ Standard Hunt Speed"
        )
        lines.append(
            f"<b>{html.escape(pl.display_name)}</b>\n"
            f"• {pl.max_accounts} OCI Accounts · {pl.max_concurrent_jobs} Concurrent Jobs\n"
            f"• {ssh_txt} · {kv_txt}{int_txt}"
        )
        if pl.name.upper() not in ("FREE", "UNLIMITED"):
            pick_btns.append(
                InlineKeyboardButton(
                    text=f"Request {pl.name}...", callback_data=f"upg:pick:{pl.name}"
                )
            )
    lines.append("\nTap a plan below to choose duration and send an upgrade request:")
    rows = [pick_btns[i : i + 2] for i in range(0, len(pick_btns), 2)]
    rows.append([InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")])
    return "\n\n".join(lines), InlineKeyboardMarkup(inline_keyboard=rows)


def _upgrade_duration_kb(tier_str: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📅 7 Days", callback_data=f"upg:req:{tier_str}:7"),
                InlineKeyboardButton(text="📅 30 Days", callback_data=f"upg:req:{tier_str}:30"),
                InlineKeyboardButton(text="🗓️ 180 Days", callback_data=f"upg:req:{tier_str}:180"),
            ],
            [
                InlineKeyboardButton(text="🗓️ 1 Year", callback_data=f"upg:req:{tier_str}:365"),
                InlineKeyboardButton(text="🗓️ 2 Years", callback_data=f"upg:req:{tier_str}:730"),
                InlineKeyboardButton(text="🗓️ 3 Years", callback_data=f"upg:req:{tier_str}:1095"),
            ],
            [
                InlineKeyboardButton(
                    text="⌨️ Custom Days", callback_data=f"upg:custom:{tier_str}"
                ),
                InlineKeyboardButton(text="⬅️ Back", callback_data="upg:home"),
            ],
        ]
    )


async def _send_upgrade_request_to_admins(
    bot: object,
    from_user: object,
    tier_str: str,
    days_int: int,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> bool:
    staff = await repo.list_staff_users()
    target_admins = set(admin_ids) | {
        u.telegram_user_id for u in staff if u.is_admin or u.role == UserRole.ADMIN
    }
    if not target_admins:
        return False
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"✅ Approve {tier_str} ({days_int}d)",
                    callback_data=f"adm:grant:{from_user.id}:{tier_str}:{days_int}",  # type: ignore[attr-defined]
                ),
                InlineKeyboardButton(
                    text="❌ Reject",
                    callback_data=f"adm:reject:{from_user.id}",  # type: ignore[attr-defined]
                ),
            ]
        ]
    )
    uname = f"@{html.escape(from_user.username)}" if getattr(from_user, "username", None) else "N/A"
    for admin_id in target_admins:
        try:
            await bot.send_message(  # type: ignore[attr-defined]
                admin_id,
                f"<b>Upgrade Request</b>\n"
                f"• User: {html.escape(from_user.full_name)} ({uname})\n"  # type: ignore[attr-defined]
                f"• ID: <code>{from_user.id}</code>\n"  # type: ignore[attr-defined]
                f"• Requested: <b>{tier_str}</b> ({days_int} days)",
                parse_mode="HTML",
                reply_markup=kb,
            )
        except Exception as exc:
            logging.getLogger(__name__).warning("Admin notify failed: %s", exc)
    return True


@router.message(Command("upgrade"))
@router.message(F.text == "💎 Upgrade")
async def show_upgrade_plans(
    message: Message,
    account_service: AccountService,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Display tier comparison and let users request a PRO or VIP unlock."""
    if message.from_user is None:
        return
    ent = await account_service.get_entitlements(message.from_user.id)
    text, kb = await _upgrade_home_text_kb(ent.plan_name or ent.tier.value, account_service)
    await send_single_panel(
        message, runtime_state, "upgrade", text, parse_mode="HTML", reply_markup=kb
    )


@router.callback_query(F.data.startswith("upg:"))
async def handle_upgrade_callbacks(
    callback: CallbackQuery,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    """Handle PRO/VIP plan selection, duration picking, custom days, and admin forwarding."""
    if callback.from_user is None or callback.data is None or callback.bot is None:
        return
    parts = callback.data.split(":")
    op = parts[1] if len(parts) > 1 else ""

    if op == "home":
        ent = await account_service.get_entitlements(callback.from_user.id)
        text, kb = await _upgrade_home_text_kb(ent.plan_name or ent.tier.value, account_service)
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    allowed_plans = await _resolve_requestable_plans(account_service)
    if op == "pick" and len(parts) >= 3:
        tier_str = parts[2].upper()
        if tier_str not in allowed_plans:
            await callback.answer("⛔ Invalid or restricted upgrade plan.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"Select duration for <b>{html.escape(tier_str)}</b> upgrade request:",
                parse_mode="HTML",
                reply_markup=_upgrade_duration_kb(tier_str),
            )
        return

    if op == "custom" and len(parts) >= 3:
        tier_str = parts[2].upper()
        if tier_str not in allowed_plans:
            await callback.answer("⛔ Invalid or restricted upgrade plan.", show_alert=True)
            return
        await state.set_state(AdminStates.waiting_user_upgrade_days)
        await state.update_data(upg_tier=tier_str)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                f"Enter number of days for your <b>{html.escape(tier_str)}</b> request "
                "(1–3650, e.g. 14, 90, 365):\n💡 Quick: /cancel",
                parse_mode="HTML",
            )
        return

    if op == "req" and len(parts) >= 4:
        tier_str = parts[2].upper()
        if tier_str not in allowed_plans:
            await callback.answer("⛔ Invalid or restricted upgrade plan.", show_alert=True)
            return
        try:
            days_int = int(parts[3])
        except ValueError:
            await callback.answer("⛔ Invalid duration.", show_alert=True)
            return
        if days_int < 1 or days_int > 3650:
            await callback.answer("⛔ Duration must be between 1 and 3650 days.", show_alert=True)
            return
        now_ts = time.monotonic()
        last_ts = _UPGRADE_REQ_COOLDOWN.get(callback.from_user.id, 0.0)
        if now_ts - last_ts < 60.0:
            await callback.answer(
                "⏳ Please wait a minute before sending another upgrade request.",
                show_alert=True,
            )
            return
        sent = await _send_upgrade_request_to_admins(
            callback.bot, callback.from_user, tier_str, days_int, admin_ids, repo
        )
        if not sent:
            await callback.answer("No administrators configured on this bot.", show_alert=True)
            return
        _prune_upgrade_cooldowns(now_ts)
        _UPGRADE_REQ_COOLDOWN[callback.from_user.id] = now_ts
        await callback.answer("Upgrade request sent to administrator!")
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ Your request for <b>{html.escape(tier_str)}</b> ({days_int} days) "
                "has been sent to the admin.",
                parse_mode="HTML",
            )


@router.message(AdminStates.waiting_user_upgrade_days)
async def apply_user_custom_upgrade_days(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    """Receive custom number of days for a user's PRO/VIP upgrade request."""
    if message.from_user is None or message.bot is None:
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit() or not (1 <= int(raw) <= 3650):
        await message.answer("Enter a valid integer between 1 and 3650 days (e.g., 14, 90, 365):")
        return
    days_int = int(raw)
    data = await state.get_data()
    await state.clear()
    tier_str = str(data.get("upg_tier", "VIP")).upper()
    allowed_plans = await _resolve_requestable_plans(account_service)
    if tier_str not in allowed_plans:
        await message.answer("⛔ Invalid or restricted upgrade plan.")
        return
    now_ts = time.monotonic()
    last_ts = _UPGRADE_REQ_COOLDOWN.get(message.from_user.id, 0.0)
    if now_ts - last_ts < 60.0:
        await message.answer("⏳ Please wait a minute before sending another upgrade request.")
        return
    sent = await _send_upgrade_request_to_admins(
        message.bot, message.from_user, tier_str, days_int, admin_ids, repo
    )
    if not sent:
        await message.answer("No administrators configured on this bot.")
        return
    _prune_upgrade_cooldowns(now_ts)
    _UPGRADE_REQ_COOLDOWN[message.from_user.id] = now_ts
    await message.answer(
        f"✅ Your request for <b>{html.escape(tier_str)}</b> ({days_int} days) "
        "has been sent to the admin.",
        parse_mode="HTML",
    )



async def _list_admin_candidates(
    admin_ids: FrozenSet[int], repo: SqliteRepository, viewer_id: int
) -> list[tuple[int, str]]:
    users_by_id = {u.telegram_user_id: u for u in await repo.list_staff_users()}
    visible_super = set(admin_ids) if viewer_id in admin_ids else set()
    all_ids = sorted(
        visible_super
        | {
            uid
            for uid, u in users_by_id.items()
            if (u.is_admin or u.role == UserRole.ADMIN)
            and (uid not in admin_ids or uid == viewer_id)
        }
    )
    out: list[tuple[int, str]] = []
    for uid in all_ids:
        u = users_by_id.get(uid)
        if u is None:
            u = await repo.get_user(uid)
        label = f"@{u.username} ({uid})" if (u and u.username) else str(uid)
        out.append((uid, label))
    return out


async def _render_tg_backup_menu(
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    backup_service: BackupService,
    viewer_id: int,
) -> tuple[str, InlineKeyboardMarkup]:
    candidates = await _list_admin_candidates(admin_ids, repo, viewer_id)
    selected = set(backup_service.get_telegram_recipients())
    rows: list[list[InlineKeyboardButton]] = []
    for uid, label in candidates:
        icon = "✅" if uid in selected else "⬜"
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{icon} {label}",
                    callback_data=f"adm:bk_tg_toggle:{uid}",
                )
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(text="📤 Send Backup Now", callback_data="adm:bk_tg_send"),
            InlineKeyboardButton(text="🧹 Clear All", callback_data="adm:bk_tg_clear"),
        ]
    )
    rows.append([InlineKeyboardButton(text="⬅️ Back to Backups", callback_data="adm:backups")])
    status_str = html.escape(backup_service.last_tg_status or "Not sent yet")
    text = (
        f"<b>📨 Telegram Admin Backup ({len(selected)} selected)</b>\n"
        f"• Schedule: every {int(backup_service.change_interval_seconds // 60)}m if changed, "
        f"or {int(backup_service.unchanged_interval_seconds // 3600)}h if unchanged.\n"
        f"• Last Status: <code>{status_str}</code>\n\n"
        "Tap any Admin below to toggle receiving <code>.tar.gz</code> backups in Telegram:"
    )
    return text, InlineKeyboardMarkup(inline_keyboard=rows)


async def _render_server_status(
    repo: SqliteRepository,
    system_monitor: SystemMonitor,
    runtime_state: RuntimeState,
    backup_service: BackupService,
    bot_started_at: float,
    bot_name: str = "TeleOCI Bot",
) -> tuple[str, InlineKeyboardMarkup]:
    metrics = system_monitor.collect_metrics()
    stats = await repo.get_system_stats()
    targets = await backup_service.list_targets()
    elapsed = max(0, int(time.monotonic() - bot_started_at))
    days, rem = divmod(elapsed, 86400)
    h, rem = divmod(rem, 3600)
    m, sec = divmod(rem, 60)
    uptime_str = f"{days}d {h}h {m}m {sec}s" if days > 0 else f"{h}h {m}m {sec}s"
    tz_name = backup_service._tz.key if hasattr(backup_service._tz, "key") else "Asia/Ho_Chi_Minh"
    now_str = _fmt_tz(datetime.now(timezone.utc), tz_name)

    tg_cnt = len(backup_service.get_telegram_recipients())
    tg_line = (
        f"  📨 <b>Telegram Admins ({tg_cnt})</b>: "
        f"{html.escape(backup_service.last_tg_status or 'Enabled')}"
        if tg_cnt > 0
        else "  📨 <b>Telegram Admins</b>: <i>OFF</i>"
    )
    if targets:
        bk_lines = "\n".join(
            f"  {'🟢' if t.enabled else '⏸️'} <b>{html.escape(t.name)}</b>: "
            f"{html.escape(t.last_status or 'Pending')}"
            for t in targets
        )
    else:
        bk_lines = "  <i>No backup streams configured</i>"

    maint_badge = "🚧 <b>ON</b>" if runtime_state.maintenance_mode else "🟢 <b>OFF</b>"
    text = (
        f"🖥️ <b>{html.escape(bot_name)} Server Status</b> <code>v{__version__}</code>\n"
        f"🕒 <i>Updated: {now_str}</i>\n\n"
        f"<b>📊 System Resources</b>\n"
        f"• CPU:  {_progress_bar(metrics.cpu_percent)}\n"
        f"• RAM:  {_progress_bar(metrics.memory_percent)}\n"
        f"• Disk: {_progress_bar(metrics.disk_percent)}\n\n"
        f"<b>🤖 Bot Runtime</b>\n"
        f"• Uptime: <code>{uptime_str}</code>\n"
        f"• Maintenance: {maint_badge}\n\n"
        f"<b>📦 Workload</b>\n"
        f"• Users: <b>{stats['users']}</b> | OCI Accounts: <b>{stats['accounts']}</b>\n"
        f"• Active Hunts: <b>{stats['active_jobs']}</b> | "
        f"Succeeded: <b>{stats['succeeded_jobs']}</b>\n\n"
        f"<b>💾 Backups (S3/R2: {len(targets)})</b>\n"
        f"{tg_line}\n{bk_lines}"
    )
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data="adm:status_refresh"),
                InlineKeyboardButton(text="📜 Server Logs", callback_data="syslog:refresh:15"),
            ],
            [
                InlineKeyboardButton(text="⚙️ Admin Panel", callback_data="adm:home"),
                InlineKeyboardButton(text="✖️ Close", callback_data="msg:close"),
            ],
        ]
    )
    return text, kb


@router.message(Command("status"))
@router.message(F.text == "📊 Status")
async def admin_server_status(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    system_monitor: SystemMonitor,
    runtime_state: RuntimeState,
    backup_service: BackupService,
    bot_started_at: float,
    dynamic_config: DynamicConfigService,
) -> None:
    """Admin & Moderator host server & bot runtime status."""
    if message.from_user is None:
        return
    role = await _get_staff_role(message.from_user.id, admin_ids, repo)
    if role is None:
        await message.answer("⛔ Admin or Moderator access required.")
        return
    wait_msg = await message.answer("⏳ Collecting server status, please wait...")
    text, kb = await _render_server_status(
        repo, system_monitor, runtime_state, backup_service, bot_started_at,
        bot_name=get_bot_identity(dynamic_config)[0],
    )
    await wait_msg.edit_text(text, parse_mode="HTML", reply_markup=kb)


@router.message(Command("log"))
@router.message(F.text == "📜 Logs")
async def admin_server_logs(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    memory_log_handler: MemoryLogHandler,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Admin & Moderator server application logs with Refresh / +15 Lines / Delete."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await message.answer("⛔ Admin or Moderator access required.")
        return
    lines = memory_log_handler.get_recent(limit=15)
    if not lines:
        await message.answer("No server logs recorded yet.")
        return
    chunks = chunk_log_lines("SERVER LOGS", lines)
    kb = build_log_keyboard(limit=15, is_system=True)
    for idx, chunk in enumerate(chunks):
        if idx == 0:
            await send_single_panel(
                message,
                runtime_state,
                "log",
                chunk,
                parse_mode="HTML",
                reply_markup=kb if len(chunks) == 1 else None,
            )
        else:
            await message.answer(
                chunk,
                parse_mode="HTML",
                reply_markup=kb if idx == len(chunks) - 1 else None,
            )


@router.callback_query(F.data.startswith("syslog:"))
async def handle_syslog_callback(
    callback: CallbackQuery,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    memory_log_handler: MemoryLogHandler,
) -> None:
    """Refresh server logs, load +15 more lines, enter custom count, or close."""
    if callback.from_user is None or callback.data is None:
        return
    if await _get_staff_role(callback.from_user.id, admin_ids, repo) is None:
        await callback.answer("Admin or Moderator access required.", show_alert=True)
        return
    parts = callback.data.split(":")
    action = parts[1]
    if action == "delete":
        await callback.answer("Deleted.")
        if callback.message is not None:
            await callback.message.delete()
        return

    if action == "custom":
        await state.set_state(AdminStates.waiting_syslog_lines)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter number of server log lines to display (1–500, or /cancel):"
            )
        return

    limit = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 15
    lines = memory_log_handler.get_recent(limit=limit)
    await callback.answer(f"Showing up to {limit} lines.")
    if callback.message is not None:
        if not lines:
            await callback.message.edit_text("No server logs recorded yet.")
            return
        chunks = chunk_log_lines("SERVER LOGS", lines)
        kb = build_log_keyboard(limit=limit, is_system=True)
        try:
            await callback.message.edit_text(
                chunks[0],
                parse_mode="HTML",
                reply_markup=kb if len(chunks) == 1 else None,
            )
        except Exception as exc:
            if "message is not modified" not in str(exc).lower():
                logging.getLogger(__name__).debug("Syslog edit skipped: %s", exc)
        for idx, chunk in enumerate(chunks[1:], 1):
            await callback.message.answer(
                chunk,
                parse_mode="HTML",
                reply_markup=kb if idx == len(chunks) - 1 else None,
            )


@router.message(AdminStates.waiting_syslog_lines)
async def apply_custom_syslog_lines(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    memory_log_handler: MemoryLogHandler,
) -> None:
    """Display staff-requested number of server log lines."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit() or not (1 <= int(raw) <= 500):
        await message.answer("Enter a whole number between 1 and 500 (or /cancel):")
        return
    limit = int(raw)
    await state.clear()
    lines = memory_log_handler.get_recent(limit=limit)
    if not lines:
        await message.answer("No server logs recorded yet.")
        return
    chunks = chunk_log_lines("SERVER LOGS", lines)
    kb = build_log_keyboard(limit=limit, is_system=True)
    for idx, chunk in enumerate(chunks):
        await message.answer(
            chunk,
            parse_mode="HTML",
            reply_markup=kb if idx == len(chunks) - 1 else None,
        )


@router.message(Command("admin"))
@router.message(F.text == "⚙️ Admin")
async def show_admin_dashboard(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    system_monitor: SystemMonitor,
    runtime_state: RuntimeState,
    dynamic_config: DynamicConfigService,
    backup_service: BackupService,
) -> None:
    """Display interactive Admin & Software Management dashboard."""
    if message.from_user is None:
        return
    role = await _get_staff_role(message.from_user.id, admin_ids, repo)
    if role is None:
        await message.answer("⛔ Admin or Moderator access required.")
        return
    b_name = get_bot_identity(dynamic_config)[0]
    text, kb = await _render_admin_home(
        repo, system_monitor, runtime_state, is_full_admin=(role == UserRole.ADMIN), bot_name=b_name
    )
    await send_single_panel(
        message, runtime_state, "admin", text, parse_mode="HTML", reply_markup=kb
    )


@router.message(Command("grant"))
async def admin_grant_tier(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    """Grant FREE, PRO, or VIP tier to a Telegram user: /grant <user_id> <tier> [days]."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await message.answer("⛔ Admin or Moderator access required.")
        return
    parts = (message.text or "").split()
    if len(parts) < 3:
        await message.answer("Usage: /grant <user_id> <free|pro|vip> [days]")
        return
    try:
        target_id = int(parts[1])
        tier = UserTier(parts[2].upper())
        days = int(parts[3]) if len(parts) > 3 else 30
    except (ValueError, KeyError):
        await message.answer("Invalid arguments. Example: /grant 123456789 pro 30")
        return

    actor_role = await _get_staff_role(message.from_user.id, admin_ids, repo)
    if actor_role is None:
        await message.answer("⛔ Admin or Moderator access required.")
        return
    allowed, err_msg = await _check_staff_target_permission(
        message.from_user.id,
        actor_role,
        target_id,
        admin_ids,
        repo,
        allow_self=(message.from_user.id in admin_ids),
    )
    if not allowed:
        await message.answer(err_msg)
        return
    await account_service.grant_tier(target_id, tier, days=days)
    eff_ent = await account_service.get_entitlements(target_id)
    await message.answer(
        f"✅ Updated user <code>{target_id}</code> to <b>{eff_ent.plan_name}</b> "
        f"(Accounts: {eff_ent.max_accounts}, Jobs: {eff_ent.max_concurrent_jobs}).",
        parse_mode="HTML",
    )
    if message.bot is not None:
        try:
            await message.bot.send_message(
                target_id,
                f"🎉 Your plan has been updated to <b>{eff_ent.plan_name}</b>!",
                parse_mode="HTML",
            )
        except Exception as exc:
            logging.getLogger(__name__).warning("Admin notify failed: %s", exc)


@router.message(Command("ban", "unban"))
async def admin_ban_toggle(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
    backup_service: BackupService,
    dynamic_config: DynamicConfigService,
) -> None:
    """Ban or unban a user: /ban <user_id> or /unban <user_id>."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await message.answer("⛔ Admin or Moderator access required.")
        return
    parts = (message.text or "").split()
    if len(parts) != 2 or not parts[1].isdigit():
        await message.answer("Usage: /ban <user_id> or /unban <user_id>")
        return
    target_id = int(parts[1])
    is_ban = (message.text or "").startswith("/ban")
    actor_role = await _get_staff_role(message.from_user.id, admin_ids, repo)
    if actor_role is None:
        await message.answer("⛔ Admin or Moderator access required.")
        return
    allowed, err_msg = await _check_staff_target_permission(
        message.from_user.id,
        actor_role,
        target_id,
        admin_ids,
        repo,
        allow_self=False,
    )
    if not allowed:
        await message.answer(err_msg)
        return
    await account_service.ban_user(target_id, is_ban)
    if is_ban:
        await _enforce_user_ban(
            target_id,
            sniper_engine,
            ssh_manager,
            key_vault,
            backup_service,
            dynamic_config,
            message.bot,
        )
    elif message.bot is not None:
        u = await repo.get_user(target_id)
        eff = (UserRole.ADMIN if u.is_admin else u.role) if u else UserRole.USER
        await sync_user_menu(message.bot, target_id, eff)
    await message.answer(f"✅ User {target_id} {'banned' if is_ban else 'unbanned'}.")


@router.message(Command("broadcast"))
async def admin_broadcast(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    """Broadcast an announcement to all registered Telegram users."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await message.answer("⛔ Admin or Moderator access required.")
        return
    text = (message.text or "").partition(" ")[2].strip()
    if not text:
        await message.answer("Usage: /broadcast <announcement text>")
        return
    users = await account_service.list_all_users()
    sent = 0
    if message.bot is not None:
        for u in users:
            if u.is_banned:
                continue
            try:
                await message.bot.send_message(u.telegram_user_id, f"📢 {text}")
                sent += 1
            except Exception as exc:
                logging.getLogger(__name__).warning("Broadcast failed: %s", exc)
    await message.answer(f"✅ Broadcast delivered to {sent}/{len(users)} users.")


@router.message(AdminStates.waiting_broadcast_text)
async def apply_broadcast_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    """Deliver broadcast entered from the interactive /admin panel."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await state.clear()
        return
    text = (message.text or "").strip()
    await state.clear()
    if not text or text == "/cancel":
        await message.answer("Broadcast cancelled.")
        return
    users = await account_service.list_all_users()
    sent = 0
    if message.bot is not None:
        for u in users:
            if u.is_banned:
                continue
            try:
                await message.bot.send_message(u.telegram_user_id, f"📢 {text}")
                sent += 1
            except Exception as exc:
                logging.getLogger(__name__).warning("Broadcast failed: %s", exc)
    await message.answer(f"✅ Broadcast delivered to {sent}/{len(users)} users.")


@router.callback_query(F.data.startswith("adm:"))
async def handle_admin_callback(
    callback: CallbackQuery,
    state: FSMContext,
    oci_console: OciConsoleRunner,
    admin_ids: FrozenSet[int],
    account_service: AccountService,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
    repo: SqliteRepository,
    system_monitor: SystemMonitor,
    runtime_state: RuntimeState,
    dynamic_config: DynamicConfigService,
    backup_service: BackupService,
    bot_started_at: float,
) -> None:
    """Handle interactive Admin Panel, User Management, and Software Config callbacks."""
    if callback.from_user is None or callback.data is None:
        return
    staff_role = await _get_staff_role(callback.from_user.id, admin_ids, repo)
    if staff_role is None:
        await callback.answer("Admin or Moderator access required.", show_alert=True)
        return
    is_full_admin = staff_role == UserRole.ADMIN
    is_superadmin = callback.from_user.id in admin_ids

    parts = callback.data.split(":")
    action = parts[1]

    admin_only_actions = {
        "maint", "cfg", "cfg_pick", "cfg_edit", "setint", "setalert",
        "tzmenu", "tz", "tzcustom", "sshmenu", "sshset", "sshcustom",
        "backups", "bk_tg", "bk_tg_toggle", "bk_tg_send", "bk_tg_clear",
        "bk_restore", "bk_restore_upload", "bk_restore_s3", "bk_dorestore_file",
        "bk_objrestore", "bk_doobjrestore",
        "bk_msel", "bk_mtog", "bk_msel_all", "bk_msel_clr", "bk_mdel", "bk_mdodel",
        "bk_guide", "bk_intervals", "bk_intset", "bk_intcustom",
        "bk_runall", "bk_add", "bk_list", "bk_obj", "bk_dl", "bk_objdel",
        "bk_doobjdel", "bk_use_token", "bk_reg_pick", "bk_view", "bk_run",
        "bk_toggle", "bk_ret", "bk_del", "bk_dodel", "ociconsole", "ocipick",
        "ocicancel", "ociclose", "audit", "role", "dorole", "deluser", "dodeluser",
        "plans", "plan_add", "plan_view", "plan_edit", "plan_toggle", "plan_del", "plan_dodel",
        "rkmenu", "rktog", "rkonoff", "rkall", "rknone", "rkpush",
        "autodel", "botprofile", "botname", "botdesc", "botshort",
        "bk_keep", "bk_keepset", "bk_keepcustom", "bk_delall", "bk_dodelall",
    }
    if action in admin_only_actions and not is_full_admin:
        await callback.answer("Full Admin privileges required for this action.", show_alert=True)
        return

    if action == "status_refresh":
        text, kb = await _render_server_status(
            repo, system_monitor, runtime_state, backup_service, bot_started_at,
            bot_name=get_bot_identity(dynamic_config)[0],
        )
        await callback.answer("Refreshed.")
        if callback.message is not None:
            try:
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            except Exception as exc:
                logging.getLogger(__name__).debug("Status refresh unchanged: %s", exc)
        return

    if action == "home":
        b_name = get_bot_identity(dynamic_config)[0]
        text, kb = await _render_admin_home(
            repo, system_monitor, runtime_state, is_full_admin=is_full_admin, bot_name=b_name
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "maint":
        new_val = not runtime_state.maintenance_mode
        await dynamic_config.set_setting("maintenance_mode", "1" if new_val else "0")
        b_name = get_bot_identity(dynamic_config)[0]
        text, kb = await _render_admin_home(repo, system_monitor, runtime_state, bot_name=b_name)
        await callback.answer(
            f"Maintenance Mode {'ENABLED' if runtime_state.maintenance_mode else 'DISABLED'}."
        )
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "stats":
        users = await repo.list_users(limit=1000)
        free_c = sum(1 for u in users if u.tier == UserTier.FREE)
        pro_c = sum(1 for u in users if u.tier == UserTier.PRO)
        vip_c = sum(1 for u in users if u.tier == UserTier.VIP)
        banned_c = sum(1 for u in users if u.is_banned)
        stats = await repo.get_system_stats()
        metrics = system_monitor.collect_metrics()
        await callback.answer()
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home")]
            ]
        )
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>System &amp; Tier Breakdown</b>\n"
                f"• Total Users: {len(users)} (🆓 {free_c} | 🚀 {pro_c} | 👑 {vip_c} | "
                f"🚫 {banned_c} banned)\n"
                f"• OCI Profiles: {stats['accounts']}\n"
                f"• Active Jobs: {stats['active_jobs']} | Succeeded: {stats['succeeded_jobs']}\n"
                f"• Host CPU: {metrics.cpu_percent:.1f}% | RAM: {metrics.memory_percent:.1f}% | "
                f"Disk: {metrics.disk_percent:.1f}%",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "cfg":
        sources = await dynamic_config.get_sources_map()
        lines = []
        for k in EDITABLE_SETTING_KEYS:
            val = dynamic_config.get(k, "")
            disp = "••••••" if (k == "webhook_secret" and val) else (val or "(empty)")
            lines.append(f"• <code>{k}</code> = <code>{html.escape(disp)}</code> [{sources[k]}]")
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>Software Runtime Configuration</b> (DB overrides .env)\n"
                + "\n".join(lines),
                parse_mode="HTML",
                reply_markup=_build_software_config_keyboard(
                sniper_engine,
                system_monitor,
                auto_delete_user_msgs=runtime_state.auto_delete_user_messages,
            ),
            )
        return


    if action == "autodel":
        new_val = not runtime_state.auto_delete_user_messages
        await dynamic_config.set_setting("auto_delete_user_messages", "1" if new_val else "0")
        sources = await dynamic_config.get_sources_map()
        lines = []
        for k in EDITABLE_SETTING_KEYS:
            val = dynamic_config.get(k, "")
            disp = "••••••" if (k == "webhook_secret" and val) else (val or "(empty)")
            lines.append(f"• <code>{k}</code> = <code>{html.escape(disp)}</code> [{sources[k]}]")
        await callback.answer(
            f"Auto-delete user messages {'ENABLED' if new_val else 'DISABLED'}."
        )
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>Software Runtime Configuration</b> (DB overrides .env)\n"
                + "\n".join(lines),
                parse_mode="HTML",
                reply_markup=_build_software_config_keyboard(
                    sniper_engine,
                    system_monitor,
                    auto_delete_user_msgs=runtime_state.auto_delete_user_messages,
                ),
            )
        return

    if action == "botprofile":
        cur_name, cur_desc, cur_short = get_bot_identity(dynamic_config)
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="✏️ Set Bot Name", callback_data="adm:botname")],
                [InlineKeyboardButton(text="📝 Set Description", callback_data="adm:botdesc")],
                [
                    InlineKeyboardButton(
                        text="📄 Set Short Description", callback_data="adm:botshort"
                    )
                ],
                [InlineKeyboardButton(text="⬅️ Back to Config", callback_data="adm:cfg")],
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>🤖 Bot Name &amp; Description</b>\n"
                f"• Name: <code>{html.escape(cur_name)}</code>\n"
                f"• Short Desc: <code>{html.escape(cur_short)}</code>\n"
                f"• Description: <code>{html.escape(cur_desc)}</code>",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "botname":
        await state.set_state(AdminStates.waiting_bot_name)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer("Enter new Bot Name (1–64 chars, or /cancel):")
        return

    if action == "botdesc":
        await state.set_state(AdminStates.waiting_bot_desc)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter new Bot Description (shown on empty chat, max 512 chars):\n"
                    "💡 Quick: /empty (clear) · /cancel"
            )
        return

    if action == "botshort":
        await state.set_state(AdminStates.waiting_bot_short_desc)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter new Bot Short Description (shown on profile, max 120 chars):\n"
                    "💡 Quick: /empty (clear) · /cancel"
            )
        return

    if action == "rkmenu":
        text, kb = _render_reply_keyboard_settings(dynamic_config)
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "rktog":
        key = parts[2].strip().lower()
        if key not in REPLY_KEYBOARD_VALID_KEYS:
            await callback.answer("Invalid button key.", show_alert=True)
            return
        cur = get_enabled_reply_keys(dynamic_config)
        if key in cur:
            cur.discard(key)
        else:
            cur.add(key)
        ordered = [k for k, _, _, _ in REPLY_KEYBOARD_CATALOG if k in cur]
        new_val = (
            "ALL"
            if len(ordered) == len(REPLY_KEYBOARD_CATALOG)
            else (",".join(ordered) if ordered else "NONE")
        )
        await dynamic_config.set_setting("reply_keyboard_buttons", new_val)
        text, kb = _render_reply_keyboard_settings(
            dynamic_config, notice=f"✅ Toggled <code>{html.escape(key)}</code>."
        )
        await callback.answer("Updated.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "rkonoff":
        cur_on = dynamic_config.get("reply_keyboard_enabled", "1") == "1"
        await dynamic_config.set_setting("reply_keyboard_enabled", "0" if cur_on else "1")
        text, kb = _render_reply_keyboard_settings(
            dynamic_config,
            notice=f"{'🔴 Disabled' if cur_on else '🟢 Enabled'} Reply Keyboard.",
        )
        await callback.answer("Updated.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "rkall":
        await dynamic_config.set_setting("reply_keyboard_buttons", "ALL")
        text, kb = _render_reply_keyboard_settings(
            dynamic_config, notice="✅ Enabled all Quick Menu buttons."
        )
        await callback.answer("All enabled.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "rknone":
        await dynamic_config.set_setting("reply_keyboard_buttons", "NONE")
        text, kb = _render_reply_keyboard_settings(
            dynamic_config, notice="🗑 Cleared all Quick Menu buttons."
        )
        await callback.answer("Cleared.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "rkpush":
        rk = build_reply_keyboard(staff_role, dynamic_config, is_banned=False)
        await callback.answer("Applied to your chat!")
        if callback.message is not None:
            await callback.message.answer(
                "✅ Quick Menu applied.",
                reply_markup=rk,
            )
        return

    if action == "tzmenu":
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>Log Timezone</b> (Current: <code>{dynamic_config.get('log_timezone')}</code>)",
                parse_mode="HTML",
                reply_markup=build_timezone_keyboard(),
            )
        return

    if action == "sshmenu":
        cur_min = int(float(dynamic_config.get("ssh_idle_timeout_seconds", "900")) // 60)
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(text="5 min", callback_data="adm:sshset:300"),
                    InlineKeyboardButton(text="15 min (Default)", callback_data="adm:sshset:900"),
                ],
                [
                    InlineKeyboardButton(text="30 min", callback_data="adm:sshset:1800"),
                    InlineKeyboardButton(text="60 min", callback_data="adm:sshset:3600"),
                ],
                [InlineKeyboardButton(text="⌨️ Custom Minutes", callback_data="adm:sshcustom")],
                [InlineKeyboardButton(text="⬅️ Back to Config", callback_data="adm:cfg")],
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>SSH Terminal Timeout</b> (Current: <b>{cur_min} min</b>)\n"
                "Applies to both idle session timeout and hung command execution timeout:",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "sshset":
        sec = parts[2]
        await dynamic_config.set_setting("ssh_idle_timeout_seconds", sec)
        await dynamic_config.set_setting("ssh_command_timeout_seconds", sec)
        await callback.answer(f"SSH timeout set to {int(sec) // 60} min.")
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ SSH Terminal timeout updated to <b>{int(sec) // 60} minutes</b>.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="⬅️ Back to Config", callback_data="adm:cfg")]
                    ]
                ),
            )
        return

    if action == "sshcustom":
        await state.set_state(AdminStates.waiting_custom_ssh_timeout)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter SSH timeout in minutes (e.g., 15, min 1):\n"
                "💡 Quick: /cancel"
            )
        return

    if action == "ociconsole":
        if not is_superadmin:
            await callback.answer("⛔ Only SuperAdmin can use OCI Console.", show_alert=True)
            return
        accs = await account_service.list_accounts(callback.from_user.id)
        if not accs:
            await callback.answer("Link an OCI account via /connect first.", show_alert=True)
            return
        rows = [
            [
                InlineKeyboardButton(
                    text=f"☁️ {acc.profile_name} ({acc.region})",
                    callback_data=f"adm:ocipick:{acc.id}",
                )
            ]
            for acc in accs
        ]
        rows.append([InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home")])
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>Admin OCI Console</b>\nSelect an OCI profile to run CLI commands:",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return

    if action == "ocipick":
        if not is_superadmin:
            await callback.answer("⛔ Only SuperAdmin can use OCI Console.", show_alert=True)
            return
        acc_id = parts[2]
        await state.set_state(AdminStates.oci_console_active)
        await state.update_data(oci_console_acc_id=acc_id)
        await callback.answer("OCI Console ready!")
        if callback.message is not None:
            await callback.message.answer(
                "🖥️ <b>OCI Console Ready</b>\n"
                "Send any OCI CLI command (e.g., <code>iam region list</code> or "
                "<code>os ns get</code>), or tap Close / send /exit:",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="🛑 Close OCI Console", callback_data="adm:ociclose"
                            )
                        ]
                    ]
                ),
            )
        return

    if action == "ocicancel":
        cancelled = oci_console.cancel(callback.from_user.id)
        await callback.answer("Cancelling command..." if cancelled else "No active command.")
        return

    if action == "ociclose":
        await state.clear()
        await callback.answer("OCI Console closed.")
        if callback.message is not None:
            await callback.message.answer("🔒 OCI Console closed.")
        return

    if action == "cfg_pick":
        try:
            page = int(parts[2]) if len(parts) > 2 else 0
        except ValueError:
            page = 0
        text, kb = await _render_all_settings_page(dynamic_config, page=page)
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "cfg_edit":
        key_name = parts[2]
        sources = await dynamic_config.get_sources_map()
        defaults = dynamic_config._env_defaults()
        cur_val = dynamic_config.get(key_name, "")
        def_val = defaults.get(key_name, "")
        if key_name == "webhook_secret":
            cur_disp = "***" if cur_val else "(empty)"
            def_disp = "***" if def_val else "(empty)"
        else:
            cur_disp = cur_val or "(empty)"
            def_disp = def_val or "(empty)"
        src_badge = "🟢 DB" if sources.get(key_name) == "DB" else "⚪ Default"
        await state.set_state(AdminStates.waiting_setting_value)
        await state.update_data(edit_setting_key=key_name)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                f"✏️ <b>Edit Setting:</b> <code>{html.escape(key_name)}</code>\n"
                f"• <b>Current:</b> <code>{html.escape(cur_disp)}</code> ({src_badge})\n"
                f"• <b>Default (.env):</b> <code>{html.escape(def_disp)}</code>\n\n"
                "Send new value, <code>/empty</code> to clear, or <code>RESET</code> to revert:\n"
                    "💡 Quick: /empty · /cancel",
                parse_mode="HTML",
            )
        return

    if action == "setint":
        min_s, max_s = float(parts[2]), float(parts[3])
        await dynamic_config.set_setting("hunt_min_retry_seconds", str(min_s))
        await dynamic_config.set_setting("hunt_max_retry_seconds", str(max_s))
        await callback.answer(f"Default sniper interval set to {int(min_s)}-{int(max_s)}s.")
        if callback.message is not None:
            await callback.message.edit_reply_markup(
                reply_markup=_build_software_config_keyboard(sniper_engine, system_monitor)
            )
        return

    if action == "setalert":
        thresh = float(parts[2])
        await dynamic_config.set_setting("alert_cpu_threshold", str(thresh))
        await dynamic_config.set_setting("alert_mem_threshold", str(thresh))
        await dynamic_config.set_setting("alert_disk_threshold", str(thresh))
        await callback.answer(f"Host alert thresholds set to {int(thresh)}%.")
        if callback.message is not None:
            await callback.message.edit_reply_markup(
                reply_markup=_build_software_config_keyboard(sniper_engine, system_monitor)
            )
        return

    if action == "broadcast_ask":
        await state.set_state(AdminStates.waiting_broadcast_text)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter the broadcast message to send to all active users (or /cancel):"
            )
        return


    if action == "backups":
        targets = await backup_service.list_targets()
        rows = []
        for t in targets:
            icon = "🟢" if t.enabled else "⏸️"
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{icon} {t.name} ({t.retention_days}d) · {t.last_status or 'New'}",
                        callback_data=f"adm:bk_view:{t.id}",
                    )
                ]
            )
        tg_cnt = len(backup_service.get_telegram_recipients())
        tg_badge = f"🟢 {tg_cnt}" if tg_cnt > 0 else "OFF"
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"📨 Telegram Backup ({tg_badge})", callback_data="adm:bk_tg"
                ),
                InlineKeyboardButton(text="🚀 Run All Now", callback_data="adm:bk_runall"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(text="➕ Add S3/R2 Stream", callback_data="adm:bk_add"),
                InlineKeyboardButton(text="♻️ Restore Backup", callback_data="adm:bk_restore"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(
                    text="⏱️ Backup Intervals", callback_data="adm:bk_intervals"
                ),
                InlineKeyboardButton(
                    text="📖 Setup Guide", callback_data="adm:bk_guide"
                ),
            ]
        )
        rows.append([InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home")])
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>S3 / Cloudflare R2 Backup Streams ({len(targets)})</b>\n"
                f"Schedule: every {int(backup_service.change_interval_seconds // 60)}m if changed, "
                f"or {int(backup_service.unchanged_interval_seconds // 3600)}h if unchanged.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return


    if action == "bk_intervals":
        c_min = int(backup_service.change_interval_seconds // 60)
        u_hr = int(backup_service.unchanged_interval_seconds // 3600)
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="⚡ 30m / 12h", callback_data="adm:bk_intset:1800:43200"
                    ),
                    InlineKeyboardButton(
                        text="🛡️ 1h / 24h (Default)", callback_data="adm:bk_intset:3600:86400"
                    ),
                ],
                [
                    InlineKeyboardButton(
                        text="🐢 6h / 48h", callback_data="adm:bk_intset:21600:172800"
                    ),
                    InlineKeyboardButton(
                        text="⌨️ Custom Intervals", callback_data="adm:bk_intcustom"
                    ),
                ],
                [InlineKeyboardButton(text="⬅️ Back to Backups", callback_data="adm:backups")],
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>Backup Schedule Intervals</b>\n"
                f"• When DB/config changed: every <b>{c_min} min</b>\n"
                f"• When unchanged: every <b>{u_hr} hours</b>\n\n"
                "Choose a preset or enter custom intervals:",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "bk_intset":
        chg_s, unchg_s = float(parts[2]), float(parts[3])
        await dynamic_config.set_setting("backup_change_interval_seconds", str(int(chg_s)))
        await dynamic_config.set_setting("backup_unchanged_interval_seconds", str(int(unchg_s)))
        await callback.answer(
            f"Updated: {int(chg_s // 60)}m (changed) / {int(unchg_s // 3600)}h (unchanged)."
        )
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ Backup intervals updated to <b>{int(chg_s // 60)}m</b> (if changed) / "
                f"<b>{int(unchg_s // 3600)}h</b> (if unchanged).",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="⬅️ Back to Backups", callback_data="adm:backups"
                            )
                        ]
                    ]
                ),
            )
        return

    if action == "bk_intcustom":
        await state.set_state(AdminStates.bk_waiting_custom_intervals)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter 'CHANGED_MINUTES UNCHANGED_HOURS' (e.g., '60 24' or '15 6'):\n"
                    "💡 Quick: /cancel"
            )
        return

    if action == "bk_runall":
        await callback.answer("⏳ Running backups...")
        wait_msg = (
            await callback.message.answer("⏳ Running all backups, please wait...")
            if callback.message is not None
            else None
        )
        res = await backup_service.run_backup_cycle(force=True)
        summary = "\n".join(f"• {k}: {v}" for k, v in res.items()) or "No targets configured."
        if wait_msg is not None:
            await wait_msg.edit_text(
                f"<b>Backup Run Summary:</b>\n{html.escape(summary)}", parse_mode="HTML"
            )
        return

    if action == "bk_add":
        await state.set_state(AdminStates.bk_waiting_name)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter a short name for this backup stream (e.g., r2-primary, aws-dr):\n"
                    "💡 Quick: /cancel"
            )
        return

    if action == "bk_tg":
        text, kb = await _render_tg_backup_menu(
            admin_ids, repo, backup_service, callback.from_user.id
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "bk_tg_toggle":
        uid = int(parts[2])
        target_u = await repo.get_user(uid)
        is_target_staff = uid in admin_ids or (
            target_u is not None
            and not target_u.is_banned
            and (target_u.is_admin or target_u.role in (UserRole.ADMIN, UserRole.MODERATOR))
        )
        if not is_target_staff:
            await callback.answer("⛔ Only active staff can receive backups.", show_alert=True)
            return
        cur = backup_service.get_telegram_recipients()
        if uid in cur:
            cur = [x for x in cur if x != uid]
        else:
            cur.append(uid)
        await dynamic_config.set_setting(
            "backup_telegram_recipients", ",".join(str(x) for x in cur)
        )
        text, kb = await _render_tg_backup_menu(
            admin_ids, repo, backup_service, callback.from_user.id
        )
        await callback.answer("Updated Telegram backup recipients.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "bk_tg_clear":
        await dynamic_config.set_setting("backup_telegram_recipients", "")
        text, kb = await _render_tg_backup_menu(
            admin_ids, repo, backup_service, callback.from_user.id
        )
        await callback.answer("Cleared Telegram backup recipients.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "bk_tg_send":
        if not backup_service.get_telegram_recipients():
            await callback.answer("Select at least one Admin recipient first.", show_alert=True)
            return
        await callback.answer("Sending backup to selected Admins...")
        res = await backup_service.run_backup_cycle(force=True)
        text, kb = await _render_tg_backup_menu(
            admin_ids, repo, backup_service, callback.from_user.id
        )
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            await callback.message.answer(
                "📨 Telegram Backup: "
                f"<code>{html.escape(res.get('Telegram Admins', 'Done'))}</code>",
                parse_mode="HTML",
            )
        return

    if action == "bk_restore":
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="📤 Upload / Send File (.tar.gz)",
                        callback_data="adm:bk_restore_upload",
                    )
                ],
                [
                    InlineKeyboardButton(
                        text="☁️ Pick from S3 / R2 Stream",
                        callback_data="adm:bk_restore_s3",
                    )
                ],
                [InlineKeyboardButton(text="⬅️ Back to Backups", callback_data="adm:backups")],
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>♻️ Restore Database &amp; Settings</b>\n\n"
                "Choose how you want to restore:",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "bk_restore_upload":
        await state.set_state(AdminStates.bk_waiting_restore_file)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                f"Send or forward a {html.escape(get_bot_identity(dynamic_config)[0])} "
                "backup file (<code>.tar.gz</code>) here "
                "(or /cancel):",
                parse_mode="HTML",
            )
        return

    if action == "bk_restore_s3":
        targets = await backup_service.list_targets()
        if not targets:
            await callback.answer("No S3/R2 streams configured.", show_alert=True)
            return
        rows = [
            [
                InlineKeyboardButton(
                    text=f"📦 {t.name} ({t.bucket})",
                    callback_data=f"adm:bk_list:{t.id}:0",
                )
            ]
            for t in targets
        ]
        rows.append([InlineKeyboardButton(text="⬅️ Back", callback_data="adm:bk_restore")])
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "Select an S3/R2 stream to browse &amp; restore a backup file:",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return

    if action == "bk_dorestore_file":
        data = await state.get_data()
        file_id = data.get("pending_restore_file_id")
        fname = str(data.get("pending_restore_fname", "backup.tar.gz"))
        src_chat_id = data.get("pending_restore_chat_id")
        src_msg_id = data.get("pending_restore_msg_id")
        await state.clear()
        if not file_id or callback.bot is None:
            await callback.answer("No pending restore file found.", show_alert=True)
            return
        await callback.answer("⏳ Restoring...")
        wait_msg = (
            await callback.message.edit_text("⏳ Downloading & restoring backup, please wait...")
            if callback.message is not None
            else None
        )
        try:
            buf = io.BytesIO()
            await callback.bot.download(file_id, destination=buf)
            info = await backup_service.restore_from_bundle(buf.getvalue())
            await _record_audit(
                repo, callback.from_user.id, callback.from_user.username,
                staff_role, "RESTORE_BACKUP", str(fname)
            )
            await dynamic_config.load()
            await account_service.sync_plans_cache()
            for super_id in admin_ids:
                await account_service.ensure_user(super_id, None)
                await repo.set_user_role(super_id, UserRole.ADMIN)
                await repo.set_user_banned(super_id, False)
            if src_chat_id and src_msg_id:
                try:
                    await callback.bot.delete_message(
                        chat_id=int(src_chat_id), message_id=int(src_msg_id)
                    )
                except Exception as exc:
                    logging.getLogger(__name__).debug("Delete restore file msg failed: %s", exc)
            if wait_msg is not None:
                await wait_msg.edit_text(
                    f"✅ Restored from <code>{html.escape(fname)}</code> "
                    f"({info['db_bytes']:,} bytes DB · integrity {info['integrity']}).\n"
                    "🗑️ Uploaded backup message removed from chat.",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [InlineKeyboardButton(text="⬅️ Back to Admin", callback_data="adm:home")]
                        ]
                    ),
                )
        except Exception as exc:
            if wait_msg is not None:
                await wait_msg.edit_text(f"❌ Restore failed: {exc}")
        return

    if action == "bk_guide":
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(text="➕ Add S3/R2 Stream", callback_data="adm:bk_add"),
                    InlineKeyboardButton(text="⬅️ Back to Backups", callback_data="adm:backups"),
                ]
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>📖 S3 &amp; Cloudflare R2 Backup Setup Guide</b>\n\n"
                "<b>1. Cloudflare R2 (Recommended - Free 10GB/mo):</b>\n"
                "• Open Cloudflare Dashboard → <b>R2 Object Storage</b> → <b>Create bucket</b>.\n"
                "• Go to <b>Manage R2 API Tokens</b> → <b>Create API token</b> "
                "(Permissions: <i>Object Read &amp; Write</i>).\n"
                "• Copy the <b>S3 Endpoint</b> "
                "(<code>https://&lt;acct_id&gt;.r2.cloudflarestorage.com/&lt;bucket&gt;</code>) — "
                "the bot auto-extracts the bucket name!\n"
                "• Region: <code>auto</code>.\n"
                "• Paste <b>Access Key ID + Secret Access Key</b>, OR tap "
                "<b>Use R2 API Token</b> if you only copied the Bearer token.\n\n"
                "<b>2. AWS S3:</b>\n"
                "• AWS Console → <b>S3</b> → <b>Create bucket</b> (Block all public access ON).\n"
                "• <b>IAM</b> → <b>Users</b> → Create user with S3 permissions "
                "(<code>PutObject</code>, <code>GetObject</code>, <code>ListBucket</code>, "
                "<code>DeleteObject</code>) → <b>Create access key</b>.\n"
                "• Endpoint: <code>https://s3.&lt;region&gt;.amazonaws.com</code> "
                "(e.g., <code>https://s3.ap-southeast-1.amazonaws.com</code>).\n"
                "• Region: e.g., <code>ap-southeast-1</code>.",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "bk_list":
        tid = parts[2]
        page = int(parts[3]) if len(parts) > 3 else 0
        t = await backup_service.get_target(tid)
        if t is None:
            await callback.answer("Backup stream not found.", show_alert=True)
            return
        try:
            objs = await backup_service.list_target_objects(tid)
        except Exception as exc:
            await callback.answer(f"Failed to list backups: {exc}", show_alert=True)
            return
        await state.update_data(bk_obj_keys={tid: [o.key for o in objs]})
        page_size = 8
        chunk = objs[page * page_size : (page + 1) * page_size]
        rows = []
        for offset, obj in enumerate(chunk):
            idx = page * page_size + offset
            fname = Path(obj.key).name or obj.key
            size_kb = max(1, obj.size // 1024)
            dt_str = obj.last_modified.astimezone(backup_service._tz).strftime("%m-%d %H:%M")
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"📦 {fname[:28]} ({size_kb}KB) · {dt_str}",
                        callback_data=f"adm:bk_obj:{tid}:{idx}",
                    )
                ]
            )
        nav = []
        if page > 0:
            nav.append(
                InlineKeyboardButton(text="◀️ Prev", callback_data=f"adm:bk_list:{tid}:{page - 1}")
            )
        if (page + 1) * page_size < len(objs):
            nav.append(
                InlineKeyboardButton(text="Next ▶️", callback_data=f"adm:bk_list:{tid}:{page + 1}")
            )
        if nav:
            rows.append(nav)
        if objs:
            rows.append(
                [
                    InlineKeyboardButton(
                        text="☑️ Multi-Delete", callback_data=f"adm:bk_msel:{tid}:{page}"
                    )
                ]
            )
        rows.append(
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"adm:bk_list:{tid}:{page}"),
                InlineKeyboardButton(text="⬅️ Back", callback_data=f"adm:bk_view:{tid}"),
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>📦 Backups in {html.escape(t.name)} ({len(objs)})</b>\n"
                "Tap any backup file to download or delete it:",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return

    if action in ("bk_msel", "bk_mtog", "bk_msel_all", "bk_msel_clr"):
        tid = parts[2]
        page = int(parts[3]) if len(parts) > 3 else 0
        t_obj = await backup_service.get_target(tid)
        if t_obj is None:
            await callback.answer("Backup stream not found.", show_alert=True)
            return
        data = await state.get_data()
        keys_list: list[str] = data.get("bk_obj_keys", {}).get(tid, [])
        if not keys_list:
            objs = await backup_service.list_target_objects(tid)
            keys_list = [o.key for o in objs]
            await state.update_data(bk_obj_keys={tid: keys_list})

        sel_map: dict[str, list[int]] = dict(data.get("bk_multi_sel", {}))
        sel_set = set(sel_map.get(tid, []))
        page_size = 8
        start_i = page * page_size
        end_i = min(len(keys_list), start_i + page_size)

        if action == "bk_mtog" and len(parts) > 4:
            idx = int(parts[4])
            if idx in sel_set:
                sel_set.remove(idx)
            else:
                sel_set.add(idx)
        elif action == "bk_msel_all":
            sel_set.update(range(start_i, end_i))
        elif action == "bk_msel_clr":
            sel_set.clear()

        sel_map[tid] = sorted(sel_set)
        await state.update_data(bk_multi_sel=sel_map)

        rows = []
        for idx in range(start_i, end_i):
            fname = Path(keys_list[idx]).name or keys_list[idx]
            icon = "✅" if idx in sel_set else "⬜"
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{icon} {fname[:38]}",
                        callback_data=f"adm:bk_mtog:{tid}:{page}:{idx}",
                    )
                ]
            )
        nav = []
        if page > 0:
            nav.append(
                InlineKeyboardButton(text="◀️ Prev", callback_data=f"adm:bk_msel:{tid}:{page - 1}")
            )
        if end_i < len(keys_list):
            nav.append(
                InlineKeyboardButton(text="Next ▶️", callback_data=f"adm:bk_msel:{tid}:{page + 1}")
            )
        if nav:
            rows.append(nav)
        rows.append(
            [
                InlineKeyboardButton(
                    text="☑️ Select Page", callback_data=f"adm:bk_msel_all:{tid}:{page}"
                ),
                InlineKeyboardButton(
                    text="🧹 Clear", callback_data=f"adm:bk_msel_clr:{tid}:{page}"
                ),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🗑️ Delete Selected ({len(sel_set)})",
                    callback_data=f"adm:bk_mdel:{tid}",
                ),
                InlineKeyboardButton(text="⬅️ Back", callback_data=f"adm:bk_list:{tid}:{page}"),
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>☑️ Multi-Delete Backups: {html.escape(t_obj.name)}</b>\n"
                f"Selected: <b>{len(sel_set)}</b> / {len(keys_list)} file(s). "
                "Tap files to toggle:",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return

    if action == "bk_mdel":
        tid = parts[2]
        data = await state.get_data()
        sel_list: list[int] = data.get("bk_multi_sel", {}).get(tid, [])
        if not sel_list:
            await callback.answer("Select at least one backup file first.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Multi-Delete</b>\n\n"
                f"Permanently delete <b>{len(sel_list)}</b> backup file(s) from S3/R2?",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text=f"✅ Confirm Delete ({len(sel_list)})",
                                callback_data=f"adm:bk_mdodel:{tid}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"adm:bk_msel:{tid}:0"
                            ),
                        ]
                    ]
                ),
            )
        return

    if action == "bk_mdodel":
        tid = parts[2]
        data = await state.get_data()
        keys_list = data.get("bk_obj_keys", {}).get(tid, [])
        sel_list = data.get("bk_multi_sel", {}).get(tid, [])
        await callback.answer("⏳ Deleting selected backups...")
        wait_msg = (
            await callback.message.edit_text(
                f"⏳ Deleting {len(sel_list)} backup file(s) from S3/R2, please wait..."
            )
            if callback.message is not None
            else None
        )
        deleted_ok = 0
        for idx in sel_list:
            if 0 <= idx < len(keys_list):
                try:
                    await backup_service.delete_target_object(tid, keys_list[idx])
                    deleted_ok += 1
                except Exception as exc:
                    logging.getLogger(__name__).warning("Multi-delete failed: %s", exc)
        sel_map = dict(data.get("bk_multi_sel", {}))
        sel_map.pop(tid, None)
        await state.update_data(bk_multi_sel=sel_map)
        if wait_msg is not None:
            await wait_msg.edit_text(
                f"🗑️ Deleted <b>{deleted_ok}/{len(sel_list)}</b> backup file(s) from S3/R2.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="⬅️ Back to List", callback_data=f"adm:bk_list:{tid}:0"
                            )
                        ]
                    ]
                ),
            )
        return

    if action in (
        "bk_obj", "bk_dl", "bk_objdel", "bk_doobjdel", "bk_objrestore", "bk_doobjrestore"
    ):
        tid, idx = parts[2], int(parts[3])
        data = await state.get_data()
        keys_map = data.get("bk_obj_keys", {})
        keys_list = keys_map.get(tid)
        objs = None
        if keys_list is None or idx >= len(keys_list):
            objs = await backup_service.list_target_objects(tid)
            keys_list = [o.key for o in objs]
            await state.update_data(bk_obj_keys={tid: keys_list})
        if idx < 0 or idx >= len(keys_list):
            await callback.answer("Backup object no longer exists.", show_alert=True)
            return
        obj_key = keys_list[idx]
        fname = Path(obj_key).name or obj_key

        if action == "bk_obj":
            if objs is None:
                objs = await backup_service.list_target_objects(tid)
            match = next((o for o in objs if o.key == obj_key), None)
            size_info = f"{match.size:,} bytes" if match else "Unknown"
            mod_info = (
                _fmt_tz(match.last_modified, dynamic_config.get("log_timezone", "Asia/Ho_Chi_Minh"))
                if match
                else "Unknown"
            )
            kb = InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="⬇️ Download", callback_data=f"adm:bk_dl:{tid}:{idx}"
                        ),
                        InlineKeyboardButton(
                            text="♻️ Restore", callback_data=f"adm:bk_objrestore:{tid}:{idx}"
                        ),
                        InlineKeyboardButton(
                            text="🗑️ Delete", callback_data=f"adm:bk_objdel:{tid}:{idx}"
                        ),
                    ],
                    [
                        InlineKeyboardButton(
                            text="⬅️ Back to List", callback_data=f"adm:bk_list:{tid}:0"
                        )
                    ],
                ]
            )
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"<b>📦 Backup File Details</b>\n"
                    f"• Name: <code>{html.escape(fname)}</code>\n"
                    f"• Key: <code>{html.escape(obj_key)}</code>\n"
                    f"• Size: {size_info}\n"
                    f"• Modified: {mod_info}",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return

        if action == "bk_dl":
            await callback.answer("⏳ Downloading...")
            wait_msg = (
                await callback.message.answer("⏳ Downloading backup file, please wait...")
                if callback.message is not None
                else None
            )
            try:
                raw_bytes = await backup_service.download_target_object(tid, obj_key)
                if callback.message is not None:
                    await callback.message.answer_document(
                        BufferedInputFile(raw_bytes, filename=fname),
                        caption=f"📦 Backup: <code>{html.escape(fname)}</code>",
                        parse_mode="HTML",
                    )
                if wait_msg is not None:
                    await wait_msg.delete()
            except Exception as exc:
                if wait_msg is not None:
                    await wait_msg.edit_text(f"Download failed: {exc}")
            return

        if action == "bk_objrestore":
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Restore from S3/R2</b>\n\n"
                    f"Restore database &amp; settings from <code>{html.escape(fname)}</code>?\n"
                    f"<i>(Current DB will be saved to .pre_restore.bak before overwriting.)</i>",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="✅ Confirm Restore",
                                    callback_data=f"adm:bk_doobjrestore:{tid}:{idx}",
                                ),
                                InlineKeyboardButton(
                                    text="❌ Cancel",
                                    callback_data=f"adm:bk_obj:{tid}:{idx}",
                                ),
                            ]
                        ]
                    ),
                )
            return

        if action == "bk_doobjrestore":
            await callback.answer("⏳ Downloading & restoring...")
            wait_msg = (
                await callback.message.answer("⏳ Downloading & restoring backup, please wait...")
                if callback.message is not None
                else None
            )
            try:
                raw_bytes = await backup_service.download_target_object(tid, obj_key)
                info = await backup_service.restore_from_bundle(raw_bytes)
                await _record_audit(
                    repo, callback.from_user.id, callback.from_user.username,
                    staff_role, "RESTORE_BACKUP", str(obj_key)
                )
                await dynamic_config.load()
                await account_service.sync_plans_cache()
                for super_id in admin_ids:
                    await account_service.ensure_user(super_id, None)
                    await repo.set_user_role(super_id, UserRole.ADMIN)
                    await repo.set_user_banned(super_id, False)
                if wait_msg is not None:
                    await wait_msg.edit_text(
                        f"✅ Restored from <code>{html.escape(fname)}</code> "
                        f"({info['db_bytes']:,} bytes DB · integrity {info['integrity']}).",
                        parse_mode="HTML",
                        reply_markup=InlineKeyboardMarkup(
                            inline_keyboard=[
                                [
                                    InlineKeyboardButton(
                                        text="⬅️ Back to Admin", callback_data="adm:home"
                                    )
                                ]
                            ]
                        ),
                    )
            except Exception as exc:
                if wait_msg is not None:
                    await wait_msg.edit_text(f"❌ Restore failed: {exc}")
            return

        if action == "bk_objdel":
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Delete Backup File</b>\n\n"
                    f"Permanently delete <code>{html.escape(fname)}</code> from S3/R2?",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="✅ Confirm Delete",
                                    callback_data=f"adm:bk_doobjdel:{tid}:{idx}",
                                ),
                                InlineKeyboardButton(
                                    text="❌ Cancel",
                                    callback_data=f"adm:bk_obj:{tid}:{idx}",
                                ),
                            ]
                        ]
                    ),
                )
            return

        if action == "bk_doobjdel":
            try:
                await backup_service.delete_target_object(tid, obj_key)
                await callback.answer("Backup deleted.")
                if callback.message is not None:
                    await callback.message.edit_text(
                        f"🗑️ Deleted backup <code>{html.escape(fname)}</code>.",
                        parse_mode="HTML",
                        reply_markup=InlineKeyboardMarkup(
                            inline_keyboard=[
                                [
                                    InlineKeyboardButton(
                                        text="⬅️ Back to List",
                                        callback_data=f"adm:bk_list:{tid}:0",
                                    )
                                ]
                            ]
                        ),
                    )
            except Exception as exc:
                await callback.answer(f"Delete failed: {exc}", show_alert=True)
            return

    if action == "bk_use_token":
        await state.update_data(bk_access_key="__BEARER__")
        await state.set_state(AdminStates.bk_waiting_secret_key)
        await callback.answer("Using R2 API Token mode.")
        if callback.message is not None:
            await callback.message.answer(
                "Enter your Cloudflare R2 API Token "
                "(will be deleted &amp; AES-256-GCM encrypted):",
                parse_mode="HTML",
            )
        return

    if action == "bk_reg_pick":
        chosen_reg = parts[2]
        await state.update_data(bk_region=chosen_reg)
        await state.set_state(AdminStates.bk_waiting_prefix)
        await callback.answer(f"Region: {chosen_reg}")
        if callback.message is not None:
            await callback.message.answer(
                f"✅ Region set to <code>{html.escape(chosen_reg)}</code>.\n"
                "Enter object key prefix (e.g., teleoci-backups/, or /empty for root):\n"
                    "💡 Quick: /empty · /cancel",
                parse_mode="HTML",
            )
        return

    if action == "bk_view":
        tid = parts[2]
        t = await backup_service.get_target(tid)
        if t is None:
            await callback.answer("Backup target not found.", show_alert=True)
            return
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(text="🚀 Backup Now", callback_data=f"adm:bk_run:{t.id}"),
                    InlineKeyboardButton(
                        text="📦 List Backups", callback_data=f"adm:bk_list:{t.id}:0"
                    ),
                ],
                [
                    InlineKeyboardButton(
                        text="⏸️ Disable" if t.enabled else "▶️ Enable",
                        callback_data=f"adm:bk_toggle:{t.id}",
                    ),
                    InlineKeyboardButton(
                        text="🗑️ Delete Stream", callback_data=f"adm:bk_del:{t.id}"
                    ),
                ],
                [
                    InlineKeyboardButton(text="📅 7d", callback_data=f"adm:bk_ret:{t.id}:7"),
                    InlineKeyboardButton(text="📅 30d", callback_data=f"adm:bk_ret:{t.id}:30"),
                    InlineKeyboardButton(text="📅 90d", callback_data=f"adm:bk_ret:{t.id}:90"),
                ],
                [
                    InlineKeyboardButton(
                        text=f"🔢 Keep Latest ({t.keep_last_n or 'All'})",
                        callback_data=f"adm:bk_keep:{t.id}",
                    ),
                    InlineKeyboardButton(
                        text="🧹 Delete All Backups",
                        callback_data=f"adm:bk_delall:{t.id}",
                    ),
                ],
                [InlineKeyboardButton(text="⬅️ Back to Backups", callback_data="adm:backups")],
            ]
        )
        keep_lbl = f"Latest {t.keep_last_n}" if t.keep_last_n > 0 else "Unlimited (by days)"
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>Backup Stream: {html.escape(t.name)}</b>\n"
                f"• Status: {'🟢 Enabled' if t.enabled else '⏸️ Disabled'}\n"
                f"• Endpoint: <code>{html.escape(t.endpoint_url)}</code>\n"
                f"• Bucket/Prefix: <code>{html.escape(t.bucket)}/{html.escape(t.prefix)}</code>\n"
                f"• Region: {html.escape(t.region)} | Retention: {t.retention_days} days\n"
                f"• Keep Latest: <b>{keep_lbl}</b>\n"
                f"• Last Backup: {t.last_backup_at or 'Never'}\n"
                f"• Last Hash: <code>{(t.last_hash or 'N/A')[:12]}</code>\n"
                f"• Last Result: {html.escape(t.last_status or 'Pending')}",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "bk_keep":
        tid = parts[2]
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(text="Keep 3", callback_data=f"adm:bk_keepset:{tid}:3"),
                    InlineKeyboardButton(text="Keep 5", callback_data=f"adm:bk_keepset:{tid}:5"),
                    InlineKeyboardButton(text="Keep 10", callback_data=f"adm:bk_keepset:{tid}:10"),
                ],
                [
                    InlineKeyboardButton(text="Keep 20", callback_data=f"adm:bk_keepset:{tid}:20"),
                    InlineKeyboardButton(
                        text="♾️ Unlimited (0)", callback_data=f"adm:bk_keepset:{tid}:0"
                    ),
                ],
                [InlineKeyboardButton(text="✏️ Custom N", callback_data=f"adm:bk_keepcustom:{tid}")],
                [InlineKeyboardButton(text="⬅️ Back", callback_data=f"adm:bk_view:{tid}")],
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "<b>🔢 Keep Latest N Backups</b>\n"
                "Choose how many newest backup files to retain on this S3/R2 stream "
                "(older ones beyond N are automatically pruned):",
                parse_mode="HTML",
                reply_markup=kb,
            )
        return

    if action == "bk_keepset":
        tid, keep_n = parts[2], int(parts[3])
        t = await backup_service.update_keep_last_n(tid, keep_n)
        await callback.answer(
            f"Keep latest set to {t.keep_last_n if t and t.keep_last_n > 0 else 'Unlimited'}."
        )
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ Updated retention limit to <b>{keep_n if keep_n > 0 else 'Unlimited'}</b>.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="⬅️ Back to Stream", callback_data=f"adm:bk_view:{tid}"
                            )
                        ]
                    ]
                ),
            )
        return

    if action == "bk_keepcustom":
        tid = parts[2]
        await state.set_state(AdminStates.bk_waiting_keep_n)
        await state.update_data(bk_keep_tid=tid)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter number of latest backups to keep (e.g. 5, or 0 for unlimited, or /cancel):"
            )
        return

    if action == "bk_delall":
        tid = parts[2]
        t_obj = await backup_service.get_target(tid)
        if t_obj is None:
            await callback.answer("Backup stream not found.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Delete ALL Backups</b>\n\n"
                f"Permanently delete <b>ALL</b> stored backup files in stream "
                f"<code>{html.escape(t_obj.name)}</code>?",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Yes, Delete All Backups",
                                callback_data=f"adm:bk_dodelall:{tid}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"adm:bk_view:{tid}"
                            ),
                        ]
                    ]
                ),
            )
        return

    if action == "bk_dodelall":
        tid = parts[2]
        await callback.answer("⏳ Deleting all backups...")
        try:
            cnt = await backup_service.delete_all_objects(tid)
            await _record_audit(
                repo, callback.from_user.id, callback.from_user.username,
                staff_role, "BACKUP_DELETE_ALL", tid, f"deleted={cnt}"
            )
            if callback.message is not None:
                await callback.message.edit_text(
                    f"🧹 Deleted <b>{cnt}</b> backup file(s) from S3/R2.",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                            InlineKeyboardButton(
                                text="⬅️ Back to Stream", callback_data=f"adm:bk_view:{tid}"
                            )
                        ]
                        ]
                    ),
                )
        except Exception as exc:
            if callback.message is not None:
                await callback.message.edit_text(f"❌ Delete all failed: {html.escape(str(exc))}")
        return

    if action == "bk_run":
        tid = parts[2]
        t = await backup_service.get_target(tid)
        if t is None:
            await callback.answer("Not found.", show_alert=True)
            return
        await callback.answer("⏳ Running backup...")
        wait_msg = (
            await callback.message.answer(
                f"⏳ Running backup '{html.escape(t.name)}', please wait..."
            )
            if callback.message is not None
            else None
        )
        res = await backup_service.run_backup_cycle(force=True)
        if wait_msg is not None:
            await wait_msg.edit_text(
                f"Backup '{html.escape(t.name)}': {html.escape(res.get(t.name, 'Done'))}",
                parse_mode="HTML",
            )
        return

    if action == "bk_toggle":
        tid = parts[2]
        t = await backup_service.toggle_target(tid)
        await callback.answer("Toggled." if t else "Not found.")
        if t is not None and callback.message is not None:
            await callback.message.answer(
                f"Stream '{t.name}' is now {'Enabled' if t.enabled else 'Disabled'}."
            )
        return

    if action == "bk_ret":
        tid, days_val = parts[2], int(parts[3])
        t = await backup_service.update_retention(tid, days_val)
        await callback.answer(f"Retention set to {days_val} days.")
        return

    if action == "bk_del":
        tid = parts[2]
        t_obj = await backup_service.get_target(tid)
        t_name = t_obj.name if t_obj else tid
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Delete Backup Stream</b>\n\n"
                f"Delete stream <code>{html.escape(t_name)}</code>?",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete Stream",
                                callback_data=f"adm:bk_dodel:{tid}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"adm:bk_view:{tid}"
                            ),
                        ]
                    ]
                ),
            )
        return

    if action == "bk_dodel":
        tid = parts[2]
        await backup_service.delete_target(tid)
        await callback.answer("Backup stream deleted.")
        if callback.message is not None:
            await callback.message.edit_text("🗑️ Backup stream deleted. Use /admin to continue.")
        return

    if action == "plans":
        text, kb = await _render_plans_menu(account_service)
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "plan_add":
        await state.set_state(AdminStates.plan_waiting_new)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter new plan as: <code>CODE ACCOUNTS JOBS SSH(1/0) VAULT(1/0)</code>\n"
                "Example: <code>ULTRA 30 10 1 1</code> (or <code>STARTER 2 1 0 0</code>):",
                parse_mode="HTML",
            )
        return

    if action == "plan_view":
        pname = parts[2].upper()
        pl = await repo.get_plan(pname)
        if pl is None:
            await callback.answer("Plan not found.", show_alert=True)
            return
        text, kb = _render_plan_detail(pl)
        await callback.answer()
        if callback.message is not None:
            try:
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            except Exception as exc:
                logging.getLogger(__name__).debug("Plan refresh unchanged: %s", exc)
        return

    if action == "plan_toggle":
        pname, field_name = parts[2].upper(), parts[3]
        pl = await repo.get_plan(pname)
        if pl is None:
            await callback.answer("Plan not found.", show_alert=True)
            return
        updated_pl = PlanConfig(
            name=pl.name,
            display_name=pl.display_name,
            max_accounts=pl.max_accounts,
            max_concurrent_jobs=pl.max_concurrent_jobs,
            allow_ssh_terminal=(
                not pl.allow_ssh_terminal if field_name == "ssh" else pl.allow_ssh_terminal
            ),
            allow_key_vault=(
                not pl.allow_key_vault if field_name == "vault" else pl.allow_key_vault
            ),
            min_hunt_interval_seconds=pl.min_hunt_interval_seconds,
            description=pl.description,
            is_system=pl.is_system,
        )
        saved_pl = await account_service.save_plan(updated_pl)
        text, kb = _render_plan_detail(saved_pl, notice=f"✅ Updated {pname} feature flag.")
        await callback.answer("Updated!")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "plan_edit":
        pname, field_name = parts[2].upper(), parts[3]
        await state.set_state(AdminStates.plan_waiting_edit)
        await state.update_data(edit_plan_name=pname, edit_plan_field=field_name)
        await callback.answer()
        prompts = {
            "acc": f"Enter new Max OCI Accounts quota for <b>{pname}</b> (integer >= 1):",
            "jobs": f"Enter new Max Concurrent Jobs quota for <b>{pname}</b> (integer >= 1):",
            "interval": (
                f"Enter minimum hunt interval in seconds for <b>{pname}</b> "
                "(e.g., 300 for 5m, or 0 for no limit):"
            ),
            "label": f"Enter new Display Name for <b>{pname}</b> (e.g., 💎 ULTRA):",
        }
        if callback.message is not None:
            await callback.message.answer(prompts[field_name], parse_mode="HTML")
        return

    if action == "plan_del":
        pname = parts[2].upper()
        if pname in ("FREE", "UNLIMITED"):
            await callback.answer(
                f"{pname} is a protected system plan and cannot be deleted.", show_alert=True
            )
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Delete Plan</b>\n\n"
                f"Delete plan <code>{html.escape(pname)}</code>? "
                "(Existing users on this plan will revert to FREE.)",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete Plan",
                                callback_data=f"adm:plan_dodel:{pname}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"adm:plan_view:{pname}"
                            ),
                        ]
                    ]
                ),
            )
        return

    if action == "plan_dodel":
        pname = parts[2].upper()
        deleted = await account_service.delete_plan(pname)
        if deleted:
            await _record_audit(
                repo, callback.from_user.id, callback.from_user.username,
                staff_role, "DELETE_PLAN", pname
            )
        text, kb = await _render_plans_menu(
            account_service,
            notice=(
                f"🗑️ Deleted plan <code>{html.escape(pname)}</code>."
                if deleted
                else "Not found."
            ),
        )
        await callback.answer("Plan deleted." if deleted else "Cannot delete.")
        if callback.message is not None:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "usearch":
        page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        data = await state.get_data()
        uids = data.get("search_uids") or []
        visible: list[User] = []
        for uid in uids:
            u = await repo.get_user(int(uid))
            if u is not None and (
                u.telegram_user_id not in admin_ids
                or u.telegram_user_id == callback.from_user.id
            ):
                visible.append(u)
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>🔍 Search Results ({len(visible)})</b>\n"
                "Tap any user to inspect/edit, or use batch Ban/Unban below:",
                parse_mode="HTML",
                reply_markup=_build_user_search_markup(visible, admin_ids, page=page),
            )
        return

    if action == "analytics":
        tz_lbl = dynamic_config.get("log_timezone", "Asia/Ho_Chi_Minh")
        a = await sniper_engine.get_analytics(telegram_user_id=None, tz_name=tz_lbl)
        lines = [
            "<b>📈 Global Sniper Analytics</b>",
            f"• Total Jobs: <b>{a.total_jobs}</b> (Success Rate: <b>{a.success_rate_pct}%</b>)",
            f"• Succeeded: <b>{a.succeeded_jobs}</b> | Active: <b>{a.running_jobs}</b> | "
            f"Stopped/Failed: <b>{a.failed_or_cancelled}</b>",
        ]
        if a.by_shape:
            lines.append("\n<b>By Shape (Succeeded / Total):</b>")
            for shp, (tot, suc) in list(a.by_shape.items())[:8]:
                lines.append(f"• <code>{html.escape(shp)}</code>: {suc}/{tot}")
        if a.by_ad:
            lines.append("\n<b>By AD (Succeeded / Total):</b>")
            for ad_k, (tot, suc) in list(a.by_ad.items())[:8]:
                lines.append(f"• <code>{html.escape(ad_k)}</code>: {suc}/{tot}")
        if a.best_hours:
            hrs = ", ".join(f"{h:02d}:00 ({cnt})" for h, cnt in a.best_hours)
            lines.append(f"\n<b>Top Hours ({html.escape(tz_lbl)}):</b> {hrs}")
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "\n".join(lines),
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[[
                        InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home")
                    ]]
                ),
            )
        return

    if action == "audit":
        page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        entries = await repo.list_audit_logs(limit=200)
        page_size = 8
        total_pages = max(1, (len(entries) + page_size - 1) // page_size)
        page = max(0, min(page, total_pages - 1))
        chunk = entries[page * page_size : (page + 1) * page_size]
        try:
            tz = ZoneInfo(dynamic_config.get("log_timezone", "Asia/Ho_Chi_Minh"))
        except Exception:
            tz = timezone.utc  # type: ignore[assignment]
        lines = [
            f"<b>📋 Admin Audit Logs ({len(entries)} entries · "
            f"Page {page + 1}/{total_pages})</b>\n"
        ]
        if not chunk:
            lines.append("<i>No audit log entries recorded yet.</i>")
        for e in chunk:
            dt_str = e.created_at.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S")
            actor_lbl = f"@{e.actor_username}" if e.actor_username else str(e.actor_user_id)
            det = f" — {html.escape(e.details[:80])}" if e.details else ""
            lines.append(
                f"• <code>{dt_str}</code> [{html.escape(e.actor_role)}] "
                f"<b>{html.escape(actor_lbl)}</b>: "
                f"<code>{html.escape(e.action)}</code> → <code>{html.escape(e.target)}</code>{det}"
            )
        rows: list[list[InlineKeyboardButton]] = []
        nav: list[InlineKeyboardButton] = []
        if page > 0:
            nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"adm:audit:{page - 1}"))
        if page + 1 < total_pages:
            nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"adm:audit:{page + 1}"))
        if nav:
            rows.append(nav)
        if callback.from_user.id in admin_ids and entries:
            rows.append(
                [InlineKeyboardButton(text="🗑️ Clear Audit Logs", callback_data="adm:audit_clr")]
            )
        rows.append([InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home")])
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "\n".join(lines),
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return

    if action == "audit_clr":
        if callback.from_user.id not in admin_ids:
            await callback.answer("⛔ Only SuperAdmin can clear audit logs.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                "⚠️ <b>Confirm Clear All Audit Logs</b>\n\n"
                "This permanently deletes all recorded admin audit logs.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Clear Logs", callback_data="adm:audit_doclr"
                            ),
                            InlineKeyboardButton(text="❌ Cancel", callback_data="adm:audit:0"),
                        ]
                    ]
                ),
            )
        return

    if action == "audit_doclr":
        if callback.from_user.id not in admin_ids:
            await callback.answer("⛔ Only SuperAdmin can clear audit logs.", show_alert=True)
            return
        deleted = await repo.clear_audit_logs()
        await callback.answer(f"Cleared {deleted} audit log entries.", show_alert=True)
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ Cleared <b>{deleted}</b> audit log entries.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="⬅️ Back to Admin Panel", callback_data="adm:home"
                            )
                        ]
                    ]
                ),
            )
        return

    if action == "user_search":
        await state.set_state(AdminStates.waiting_user_search)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter one or more Telegram User IDs or @usernames (separated by spaces/commas), "
                "e.g. <code>123456789 @alice</code> (or /cancel):",
                parse_mode="HTML",
            )
        return

    if action == "batch_ban":
        banned = parts[2] == "1"
        data = await state.get_data()
        raw_uids = [int(x) for x in data.get("search_uids", [])]
        uids: list[int] = []
        for x in raw_uids:
            ok, _ = await _check_staff_target_permission(
                callback.from_user.id, staff_role, x, admin_ids, repo, allow_self=False
            )
            if ok:
                uids.append(x)
        if not uids:
            await callback.answer("No eligible users in search results.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            label = "Ban" if banned else "Unban"
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Batch {label}</b>\n\n"
                f"{label} <b>{len(uids)}</b> matched user(s)?",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text=f"✅ Confirm {label} All ({len(uids)})",
                                callback_data=f"adm:dobatch_ban:{'1' if banned else '0'}",
                            ),
                            InlineKeyboardButton(text="❌ Cancel", callback_data="adm:users:0"),
                        ]
                    ]
                ),
            )
        return

    if action == "dobatch_ban":
        banned = parts[2] == "1"
        data = await state.get_data()
        raw_uids = [int(x) for x in data.get("search_uids", [])]
        count = 0
        for uid in raw_uids:
            ok, _ = await _check_staff_target_permission(
                callback.from_user.id, staff_role, uid, admin_ids, repo, allow_self=False
            )
            if not ok:
                continue
            await account_service.ban_user(uid, banned)
            await _record_audit(
                repo, callback.from_user.id, callback.from_user.username,
                staff_role, "BAN" if banned else "UNBAN", str(uid), "batch"
            )
            if banned:
                await _enforce_user_ban(
                    uid,
                    sniper_engine,
                    ssh_manager,
                    key_vault,
                    backup_service,
                    dynamic_config,
                    callback.bot,
                )
            elif callback.bot is not None:
                u = await repo.get_user(uid)
                eff = (UserRole.ADMIN if u.is_admin else u.role) if u else UserRole.USER
                await sync_user_menu(callback.bot, uid, eff)
            count += 1
        await callback.answer(f"Updated {count} user(s).")
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ {'Banned' if banned else 'Unbanned'} <b>{count}</b> user(s).",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="⬅️ Back to Users", callback_data="adm:users:0")]
                    ]
                ),
            )
        return

    if action == "users":
        page = int(parts[2]) if len(parts) > 2 else 0
        raw_users = await repo.list_users(limit=1000)
        all_users = [
            u
            for u in raw_users
            if u.telegram_user_id not in admin_ids
            or u.telegram_user_id == callback.from_user.id
        ]
        page_size = 8
        chunk = all_users[page * page_size : (page + 1) * page_size]
        rows = []
        for u in chunk:
            icon = "🚫" if u.is_banned else ("👑" if u.is_admin else "👤")
            uname = f"@{u.username}" if u.username else str(u.telegram_user_id)
            plan_lbl = TierPolicy.for_user(
                u, is_superadmin=(u.telegram_user_id in admin_ids)
            ).plan_name
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{icon} {uname} · {plan_lbl}",
                        callback_data=f"adm:user:{u.telegram_user_id}",
                    )
                ]
            )
        nav = []
        if page > 0:
            nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"adm:users:{page - 1}"))
        if (page + 1) * page_size < len(all_users):
            nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"adm:users:{page + 1}"))
        if nav:
            rows.append(nav)
        rows.append(
            [
                InlineKeyboardButton(text="🔍 Search Users", callback_data="adm:user_search"),
                InlineKeyboardButton(text="⬅️ Back to Admin Panel", callback_data="adm:home"),
            ]
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"<b>Registered Telegram Users ({len(all_users)})</b>\n"
                "Tap any user to manage tier or ban status:",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
            )
        return

    if action == "user":
        target_id = int(parts[2])
        if target_id in admin_ids and target_id != callback.from_user.id:
            await callback.answer("User not found.", show_alert=True)
            return
        target = await repo.get_user(target_id)
        if target is None:
            await callback.answer("User not found.", show_alert=True)
            return
        text, kb = await _render_user_detail(
            target, repo, is_full_admin, admin_ids, viewer_is_superadmin=is_superadmin
        )
        await callback.answer()
        if callback.message is not None:
            try:
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            except Exception as exc:
                logging.getLogger(__name__).debug("User refresh unchanged: %s", exc)
        return


    if action == "dur":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=is_superadmin
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        tier_str = parts[3]
        if tier_str.upper() == "UNLIMITED" and not is_superadmin:
            await callback.answer("⛔ Only SuperAdmin can assign UNLIMITED.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"Select <b>{tier_str}</b> duration for user <code>{target_id}</code>:",
                parse_mode="HTML",
                reply_markup=_build_duration_keyboard(target_id, tier_str),
            )
        return

    if action == "customdays":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=is_superadmin
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        tier_str = parts[3]
        await state.set_state(AdminStates.waiting_custom_days)
        await state.update_data(target_uid=target_id, target_tier=tier_str)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                f"Enter number of days for <b>{tier_str}</b> (user <code>{target_id}</code>, "
                "or 0 for Lifetime):\n💡 Quick: /cancel",
                parse_mode="HTML",
            )
        return

    if action == "settier":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=is_superadmin
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        plan_name = parts[3].strip().upper()
        if plan_name == "UNLIMITED" and not is_superadmin:
            await callback.answer("⛔ Only SuperAdmin can assign UNLIMITED.", show_alert=True)
            return
        days = int(parts[4])
        updated = await account_service.grant_plan(target_id, plan_name, days=days)
        await callback.answer(f"Set {target_id} to {plan_name}!")
        if callback.message is not None:
            notice = (
                f"✅ Updated <code>{target_id}</code> to <b>{html.escape(plan_name)}</b> "
                f"({'Lifetime' if days == 0 and plan_name != 'FREE' else f'{days} days'})."
                if plan_name != "FREE"
                else f"✅ Updated <code>{target_id}</code> to <b>FREE</b>."
            )
            text, kb = await _render_user_detail(
                updated,
                repo,
                is_full_admin,
                admin_ids,
                viewer_is_superadmin=is_superadmin,
        viewer_id=callback.from_user.id,
                notice=notice,
            )
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "ban":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=False
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        banned = parts[3] == "1"
        if banned:
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Ban User</b>\n\nBan user <code>{target_id}</code>?",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="✅ Confirm Ban",
                                    callback_data=f"adm:doban:{target_id}:1",
                                ),
                                InlineKeyboardButton(
                                    text="❌ Cancel", callback_data=f"adm:user:{target_id}"
                                ),
                            ]
                        ]
                    ),
                )
            return
        await account_service.ban_user(target_id, False)
        updated = await repo.get_user(target_id)
        if callback.bot is not None and updated is not None:
            eff = UserRole.ADMIN if updated.is_admin else updated.role
            await sync_user_menu(callback.bot, target_id, eff)
            try:
                await callback.bot.send_message(
                    target_id, "✅ Your account has been unbanned by an administrator."
                )
            except Exception as exc:
                logging.getLogger(__name__).debug("Unban notify failed: %s", exc)
        await callback.answer("User unbanned.")
        if callback.message is not None and updated is not None:
            text, kb = await _render_user_detail(
                updated,
                repo,
                is_full_admin,
                admin_ids,
                viewer_is_superadmin=is_superadmin,
        viewer_id=callback.from_user.id,
                notice="✅ User unbanned.",
            )
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "doban":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=False
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        banned = parts[3] == "1"
        await account_service.ban_user(target_id, banned)
        await _record_audit(
            repo, callback.from_user.id, callback.from_user.username,
            staff_role, "BAN" if banned else "UNBAN", str(target_id)
        )
        if banned:
            await _enforce_user_ban(
                target_id,
                sniper_engine,
                ssh_manager,
                key_vault,
                backup_service,
                dynamic_config,
                callback.bot,
            )
        updated = await repo.get_user(target_id)
        await callback.answer(f"User {'banned' if banned else 'unbanned'}.")
        if callback.message is not None and updated is not None:
            text, kb = await _render_user_detail(
                updated,
                repo,
                is_full_admin,
                admin_ids,
                viewer_is_superadmin=is_superadmin,
        viewer_id=callback.from_user.id,
                notice=f"🚫 User <code>{target_id}</code> has been banned.",
            )
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "deluser":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=False
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Delete User</b>\n\n"
                f"Permanently delete user <code>{target_id}</code> and wipe all of their "
                f"OCI accounts, sniper jobs, SSH keys, and runtime state?\n"
                f"<i>(The user will be treated as if they have never used the bot.)</i>",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete User",
                                callback_data=f"adm:dodeluser:{target_id}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"adm:user:{target_id}"
                            ),
                        ]
                    ]
                ),
            )
        return

    if action == "dodeluser":
        target_id = int(parts[2])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=False
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        await sniper_engine.purge_user_jobs(target_id)
        ssh_manager.clear_user_data(target_id)
        key_vault.lock_vault(target_id)
        tg_recips = backup_service.get_telegram_recipients()
        if target_id in tg_recips:
            await dynamic_config.set_setting(
                "backup_telegram_recipients",
                ",".join(str(x) for x in tg_recips if x != target_id),
            )
        deleted = await repo.delete_user(target_id)
        if deleted:
            await _record_audit(
                repo, callback.from_user.id, callback.from_user.username,
                staff_role, "DELETE_USER", str(target_id)
            )
        if callback.bot is not None:
            try:
                await callback.bot.delete_my_commands(
                    scope=BotCommandScopeChat(chat_id=target_id)
                )
            except Exception as exc:
                logging.getLogger(__name__).debug("Menu reset on delete skipped: %s", exc)
        await callback.answer("User deleted." if deleted else "User not found.")
        if callback.message is not None:
            await callback.message.edit_text(
                f"🗑️ Permanently deleted user <code>{target_id}</code> and all associated data.",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="⬅️ Back to Users", callback_data="adm:users:0")]
                    ]
                ),
            )
        return

    if action == "role":
        target_id = int(parts[2])
        new_role = UserRole(parts[3])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=False
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        if new_role == UserRole.ADMIN and not is_superadmin:
            await callback.answer("⛔ Only a SuperAdmin can assign Admin role.", show_alert=True)
            return
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                f"⚠️ <b>Confirm Role Change</b>\n\n"
                f"Set user <code>{target_id}</code> role to <b>{new_role.value}</b>?",
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text=f"✅ Confirm {new_role.value}",
                                callback_data=f"adm:dorole:{target_id}:{new_role.value}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"adm:user:{target_id}"
                            ),
                        ]
                    ]
                ),
            )
        return

    if action == "dorole":
        target_id = int(parts[2])
        new_role = UserRole(parts[3])
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=False
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        if new_role == UserRole.ADMIN and not is_superadmin:
            await callback.answer("⛔ Only a SuperAdmin can assign Admin role.", show_alert=True)
            return
        updated = await account_service.set_user_role(target_id, new_role)
        if updated is not None:
            await _record_audit(
                repo, callback.from_user.id, callback.from_user.username,
                staff_role, "SET_ROLE", str(target_id), new_role.value
            )
        await callback.answer(f"Role updated to {new_role.value}!")
        if callback.bot is not None:
            await sync_user_menu(callback.bot, target_id, new_role)
            try:
                await callback.bot.send_message(
                    target_id,
                    f"🛡️ Your {html.escape(get_bot_identity(dynamic_config)[0])} "
                    f"role has been updated to <b>{new_role.value}</b>.",
                    parse_mode="HTML",
                )
            except Exception as exc:
                logging.getLogger(__name__).warning("Role sync/notify failed: %s", exc)
        if callback.message is not None:
            text, kb = await _render_user_detail(
                updated,
                repo,
                is_full_admin,
                admin_ids,
                viewer_is_superadmin=is_superadmin,
        viewer_id=callback.from_user.id,
                notice=f"✅ Updated user <code>{target_id}</code> role to <b>{new_role.value}</b>.",
            )
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
        return

    if action == "grant":
        try:
            target_id = int(parts[2])
            days = int(parts[4])
        except (ValueError, IndexError):
            await callback.answer("⛔ Invalid grant callback payload.", show_alert=True)
            return
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=is_superadmin
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        plan_name = parts[3].strip().upper()
        valid_plans = {p.name.upper() for p in await account_service.list_plans()}
        if plan_name not in valid_plans:
            await callback.answer("⛔ Unknown plan name.", show_alert=True)
            return
        if plan_name == "UNLIMITED" and not is_superadmin:
            await callback.answer("⛔ Only SuperAdmin can assign UNLIMITED.", show_alert=True)
            return
        if days < 0 or days > 36500:
            await callback.answer("⛔ Duration must be between 0 and 36500 days.", show_alert=True)
            return
        await account_service.grant_plan(target_id, plan_name, days=days)
        eff_ent = await account_service.get_entitlements(target_id)
        dur_txt = "Lifetime" if days == 0 else f"{days} days"
        await callback.answer(f"Approved {eff_ent.plan_name} for {target_id}!")
        if callback.message is not None:
            await callback.message.edit_text(
                f"✅ Approved <b>{html.escape(eff_ent.plan_name)}</b> ({dur_txt}) "
                f"for <code>{target_id}</code>.",
                parse_mode="HTML",
            )
        if callback.bot is not None:
            try:
                await callback.bot.send_message(
                    target_id,
                    f"🎉 Your upgrade to <b>{html.escape(eff_ent.plan_name)}</b> ({dur_txt}) "
                    f"is active!\n"
                    f"• Accounts: {eff_ent.max_accounts} · Jobs: {eff_ent.max_concurrent_jobs}",
                    parse_mode="HTML",
                )
            except Exception as exc:
                logging.getLogger(__name__).warning("Notify user failed: %s", exc)
    elif action == "unban_reject":
        target_id = int(parts[2])
        await callback.answer("Unban request rejected.")
        if callback.message is not None:
            await callback.message.edit_text(
                f"❌ Rejected unban request for <code>{target_id}</code>.",
                parse_mode="HTML",
            )
        if callback.bot is not None:
            try:
                await callback.bot.send_message(
                    target_id, "❌ Your unban request was declined by an administrator."
                )
            except Exception as exc:
                logging.getLogger(__name__).debug("Unban reject notify failed: %s", exc)
    elif action == "reject":
        try:
            target_id = int(parts[2])
        except (ValueError, IndexError):
            await callback.answer("⛔ Invalid reject callback payload.", show_alert=True)
            return
        allowed, err_msg = await _check_staff_target_permission(
            callback.from_user.id, staff_role, target_id, admin_ids, repo, allow_self=is_superadmin
        )
        if not allowed:
            await callback.answer(err_msg, show_alert=True)
            return
        await callback.answer("Rejected.")
        if callback.message is not None:
            await callback.message.edit_text(
                f"❌ Rejected upgrade request for <code>{target_id}</code>.",
                parse_mode="HTML",
            )
        if callback.bot is not None:
            try:
                await callback.bot.send_message(
                    target_id,
                    "ℹ️ Your upgrade request was not approved at this time.",
                )
            except Exception as exc:
                logging.getLogger(__name__).warning("Notify user failed: %s", exc)


@router.message(AdminStates.waiting_custom_days)
async def apply_custom_tier_days(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    """Apply custom number of days (0 = lifetime) for a user's PRO/VIP tier."""
    if message.from_user is None:
        await state.clear()
        return
    role = await _get_staff_role(message.from_user.id, admin_ids, repo)
    if role is None:
        await state.clear()
        return
    is_full_admin = role == UserRole.ADMIN
    is_superadmin = message.from_user.id in admin_ids
    raw = (message.text or "").strip()
    if not raw.isdigit():
        await message.answer("Enter a non-negative integer for days (0 = Lifetime):")
        return
    days = int(raw)
    data = await state.get_data()
    await state.clear()
    target_id = int(data["target_uid"])
    allowed, err_msg = await _check_staff_target_permission(
        message.from_user.id, role, target_id, admin_ids, repo, allow_self=is_superadmin
    )
    if not allowed:
        await message.answer(err_msg)
        return
    plan_name = str(data["target_tier"]).upper()
    if plan_name == "UNLIMITED" and not is_superadmin:
        await message.answer("⛔ Only SuperAdmin can assign the UNLIMITED plan.")
        return
    updated = await account_service.grant_plan(target_id, plan_name, days=days)
    eff_ent = await account_service.get_entitlements(target_id)
    dur_label = "Lifetime" if days == 0 else f"{days} days"
    text, kb = await _render_user_detail(
        updated,
        repo,
        is_full_admin,
        admin_ids,
        viewer_is_superadmin=is_superadmin,
        viewer_id=message.from_user.id,
        notice=(
            f"✅ Updated <code>{target_id}</code> to "
            f"<b>{html.escape(eff_ent.plan_name)}</b> ({dur_label})."
        ),
    )
    await message.answer(text, parse_mode="HTML", reply_markup=kb)
    if message.bot is not None:
        try:
            await message.bot.send_message(
                target_id,
                f"🎉 Your plan has been updated to "
                f"<b>{html.escape(eff_ent.plan_name)}</b> ({dur_label})!",
                parse_mode="HTML",
            )
        except Exception as exc:
            logging.getLogger(__name__).warning("Notify user failed: %s", exc)


@router.message(AdminStates.waiting_setting_value)
async def apply_dynamic_setting_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    data = await state.get_data()
    key = data["edit_setting_key"]
    val = (message.text or "").strip()
    if key == "webhook_secret":
        try:
            await message.delete()
        except Exception as exc:
            logging.getLogger(__name__).debug("Could not delete secret msg: %s", exc)
    await state.clear()
    try:
        if val.upper() == "RESET":
            await dynamic_config.reset_setting(key)
            await message.answer(
                f"✅ Reset <code>{html.escape(key)}</code> to .env default.", parse_mode="HTML"
            )
        else:
            await dynamic_config.set_setting(key, val)
            await message.answer(
                f"✅ Saved <code>{html.escape(key)}</code> to DB.", parse_mode="HTML"
            )
    except Exception as exc:
        await message.answer(f"Failed to update setting: {exc}")


@router.message(AdminStates.bk_waiting_name)
async def bk_step_name(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    await state.update_data(bk_name=(message.text or "").strip())
    await state.set_state(AdminStates.bk_waiting_endpoint)
    await message.answer(
        "Enter S3/R2 Endpoint URL (e.g., https://<acct>.r2.cloudflarestorage.com "
        "or https://s3.ap-southeast-1.amazonaws.com):\n💡 Quick: /cancel"
    )


@router.message(AdminStates.bk_waiting_endpoint)
async def bk_step_endpoint(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    clean_ep, detected_bucket, detected_region = parse_s3_endpoint(message.text or "")
    await state.update_data(bk_endpoint=clean_ep)
    if detected_bucket:
        await state.update_data(bk_bucket=detected_bucket)
        await state.set_state(AdminStates.bk_waiting_region)
        reg_hint = detected_region or "auto"
        kb = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text=f"✅ Use '{reg_hint}'",
                        callback_data=f"adm:bk_reg_pick:{reg_hint}",
                    )
                ]
            ]
        )
        await message.answer(
            f"✅ Auto-detected Bucket: <code>{html.escape(detected_bucket)}</code>\n"
            f"Endpoint normalized to: <code>{html.escape(clean_ep)}</code>\n\n"
            "Tap below to use detected Region, or type a custom Region:",
            parse_mode="HTML",
            reply_markup=kb,
        )
        return
    await state.set_state(AdminStates.bk_waiting_bucket)
    await message.answer("Enter Bucket name:\n💡 Quick: /cancel")


@router.message(AdminStates.bk_waiting_bucket)
async def bk_step_bucket(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    await state.update_data(bk_bucket=(message.text or "").strip())
    await state.set_state(AdminStates.bk_waiting_region)
    await message.answer(
        "Enter Region (e.g., auto for Cloudflare R2, or us-east-1):\n"
        "💡 Quick: /cancel"
    )


@router.message(AdminStates.bk_waiting_region)
async def bk_step_region(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    await state.update_data(bk_region=(message.text or "").strip() or "auto")
    await state.set_state(AdminStates.bk_waiting_prefix)
    await message.answer(
        "Enter object key prefix (e.g., teleoci-backups/, or /empty for root):\n"
        "💡 Quick: /empty · /cancel"
    )


@router.message(AdminStates.bk_waiting_prefix)
async def bk_step_prefix(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    await state.update_data(bk_prefix=(message.text or "").strip())
    await state.set_state(AdminStates.bk_waiting_access_key)
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🔑 Use R2 API Token (No Key ID)",
                    callback_data="adm:bk_use_token",
                )
            ]
        ]
    )
    await message.answer(
        "Enter S3/R2 <b>Access Key ID</b>\n"
        "<i>(Or paste 'ACCESS_KEY SECRET_KEY' together, or tap below if you only "
        "have a Cloudflare R2 API Token)</i>:",
        parse_mode="HTML",
        reply_markup=kb,
    )


@router.message(AdminStates.bk_waiting_access_key)
async def bk_step_access_key(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).debug("Could not delete access key msg: %s", exc)
    raw = (message.text or "").strip()
    if raw.lower().startswith("bearer "):
        token = raw.split(None, 1)[1].strip()
        await state.update_data(bk_access_key="__BEARER__", bk_secret_key=token)
        await state.set_state(AdminStates.bk_waiting_retention)
        await message.answer(
            "✅ Saved R2 API Token (encrypted). Enter retention days (default 30):"
        )
        return
    parts_pair = raw.split()
    if len(parts_pair) == 2:
        await state.update_data(bk_access_key=parts_pair[0], bk_secret_key=parts_pair[1])
        await state.set_state(AdminStates.bk_waiting_retention)
        await message.answer(
            "✅ Saved Access Key ID &amp; Secret Key. Enter retention days (default 30):",
            parse_mode="HTML",
        )
        return
    await state.update_data(bk_access_key=raw)
    await state.set_state(AdminStates.bk_waiting_secret_key)
    await message.answer(
        "Enter S3/R2 Secret Access Key (will be deleted & AES-256-GCM encrypted):\n"
        "💡 Quick: /cancel"
    )


@router.message(AdminStates.bk_waiting_secret_key)
async def bk_step_secret_key(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).debug("Could not delete secret key msg: %s", exc)
    await state.update_data(bk_secret_key=(message.text or "").strip())
    await state.set_state(AdminStates.bk_waiting_retention)
    await message.answer("Enter retention days (default 30):\n💡 Quick: /cancel")


@router.message(AdminStates.bk_waiting_retention)
async def bk_step_retention(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    backup_service: BackupService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    raw = (message.text or "").strip()
    days = int(raw) if raw.isdigit() and int(raw) >= 1 else 30
    data = await state.get_data()
    await state.clear()
    target = await backup_service.add_target(
        name=data["bk_name"],
        endpoint_url=data["bk_endpoint"],
        bucket=data["bk_bucket"],
        region=data["bk_region"],
        prefix=data["bk_prefix"],
        access_key_id=data["bk_access_key"],
        secret_access_key=data["bk_secret_key"],
        retention_days=days,
    )
    await message.answer(
        f"✅ Added S3/R2 backup stream <b>{html.escape(target.name)}</b> "
        f"(Retention: {target.retention_days} days). Use /admin -> S3/R2 Backups to test now.",
        parse_mode="HTML",
    )


@router.message(AdminStates.bk_waiting_custom_intervals)
async def bk_step_custom_intervals(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    parts = (message.text or "").strip().split()
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        await message.answer("Enter 2 integers: CHANGED_MINUTES UNCHANGED_HOURS (e.g., 60 24):")
        return
    c_min, u_hr = int(parts[0]), int(parts[1])
    if c_min < 1 or u_hr < 1:
        await message.answer("Values must be >= 1.")
        return
    await state.clear()
    await dynamic_config.set_setting("backup_change_interval_seconds", str(c_min * 60))
    await dynamic_config.set_setting("backup_unchanged_interval_seconds", str(u_hr * 3600))
    await message.answer(
        f"✅ Backup intervals updated to <b>{c_min}m</b> (changed) / <b>{u_hr}h</b> (unchanged).",
        parse_mode="HTML",
    )


@router.callback_query(F.data.startswith("tz:"))
async def admin_timezone_callback(
    callback: CallbackQuery,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    """Handle preset timezone selection from Software Config."""
    if callback.from_user is None or callback.data is None:
        return
    if await _get_staff_role(callback.from_user.id, admin_ids, repo) != UserRole.ADMIN:
        await callback.answer("Admin access required.", show_alert=True)
        return
    if callback.data == "tz:custom":
        await state.set_state(AdminStates.waiting_custom_timezone)
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter an IANA timezone name (e.g., Asia/Ho_Chi_Minh, Asia/Tokyo, UTC):\n"
                    "💡 Quick: /cancel"
            )
        return
    tz_name = callback.data.split(":", maxsplit=2)[2]
    await dynamic_config.set_setting("log_timezone", tz_name)
    await callback.answer(f"Log timezone set to {tz_name}")
    if callback.message is not None:
        await callback.message.edit_text(
            f"✅ Software log timezone set to <b>{html.escape(tz_name)}</b>.",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [InlineKeyboardButton(text="⬅️ Back to Config", callback_data="adm:cfg")]
                ]
            ),
        )


@router.message(AdminStates.waiting_custom_timezone)
async def apply_admin_custom_timezone(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    tz_name = (message.text or "").strip()
    try:
        ZoneInfo(tz_name)
    except Exception:
        await message.answer("Invalid IANA timezone. Examples: Asia/Ho_Chi_Minh, Asia/Tokyo, UTC.")
        return
    await state.clear()
    await dynamic_config.set_setting("log_timezone", tz_name)
    await message.answer(f"✅ Software log timezone updated to {tz_name}.")


@router.message(AdminStates.waiting_custom_ssh_timeout)
async def apply_admin_custom_ssh_timeout(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit() or int(raw) < 1:
        await message.answer("Enter a positive integer for minutes (e.g., 15):")
        return
    sec = str(int(raw) * 60)
    await state.clear()
    await dynamic_config.set_setting("ssh_idle_timeout_seconds", sec)
    await dynamic_config.set_setting("ssh_command_timeout_seconds", sec)
    await message.answer(f"✅ SSH Terminal timeout updated to {raw} minutes.")


@router.message(AdminStates.oci_console_active)
async def run_admin_oci_console_cmd(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
    oci_console: OciConsoleRunner,
) -> None:
    """Execute an OCI CLI command on behalf of the Admin."""
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    cmd = (message.text or "").strip()
    if cmd.lower() in ("/exit", "/close", "exit"):
        await state.clear()
        await message.answer("🔒 OCI Console closed.")
        return
    data = await state.get_data()
    try:
        creds = await account_service.get_decrypted_credentials(
            message.from_user.id, data["oci_console_acc_id"]
        )
        kb_cancel = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(text="🛑 Cancel Command", callback_data="adm:ocicancel"),
                    InlineKeyboardButton(text="🛑 Close OCI Console", callback_data="adm:ociclose"),
                ]
            ]
        )
        kb_console = InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="🛑 Close OCI Console", callback_data="adm:ociclose")]
            ]
        )
        wait_msg = await message.answer(
            "⏳ Executing OCI CLI command, please wait...", reply_markup=kb_cancel
        )
        uid = message.from_user.id

        async def _run_oci_bg() -> None:
            try:
                code, output = await oci_console.run(creds, cmd, user_id=uid)
                chunk_size = 3400
                chunks = [
                    output[i : i + chunk_size] for i in range(0, max(1, len(output)), chunk_size)
                ][:4]
                total_parts = len(chunks)
                for idx, chunk in enumerate(chunks):
                    part_lbl = f" (Part {idx + 1}/{total_parts})" if total_parts > 1 else ""
                    is_last = idx == total_parts - 1
                    body_html = (
                        f"<b>OCI Exit {code}{part_lbl}:</b>\n<pre>{html.escape(chunk)}</pre>"
                    )
                    if idx == 0:
                        await wait_msg.edit_text(
                            body_html,
                            parse_mode="HTML",
                            reply_markup=kb_console if is_last else None,
                        )
                    else:
                        await message.answer(
                            body_html,
                            parse_mode="HTML",
                            reply_markup=kb_console if is_last else None,
                        )
            except asyncio.CancelledError:
                try:
                    await wait_msg.edit_text(
                        "🛑 OCI CLI command cancelled.", reply_markup=kb_console
                    )
                except Exception as exc:
                    logging.getLogger(__name__).debug("OCI cancel edit skipped: %s", exc)

        oci_task = asyncio.create_task(_run_oci_bg(), name=f"oci-cli-{uid}")
        oci_console.register_task(uid, oci_task)
    except Exception as exc:
        await message.answer(f"OCI Console error: {exc}")



@router.message(Command("unban_request"))
@router.message(F.text == "🙏 Unban Request")
async def cmd_unban_request(
    message: Message, state: FSMContext, repo: SqliteRepository
) -> None:
    """Allow a banned user to start an unban request via /unban_request."""
    if message.from_user is None:
        return
    u = await repo.get_user(message.from_user.id)
    if u is None or not u.is_banned:
        await message.answer("Your account is active and not suspended.")
        return
    await state.set_state(AdminStates.waiting_unban_reason)
    await message.answer("Please enter your reason for requesting an unban:\n💡 Quick: /cancel")


@router.callback_query(F.data == "unban:ask")
async def prompt_unban_reason(callback: CallbackQuery, state: FSMContext) -> None:
    """Allow a banned user to submit an unban request with a reason."""
    await state.set_state(AdminStates.waiting_unban_reason)
    await callback.answer()
    if callback.message is not None:
        await callback.message.answer(
            "Please enter your reason for requesting an unban:\n💡 Quick: /cancel"
        )


@router.message(AdminStates.waiting_unban_reason)
async def submit_unban_reason(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    """Forward a banned user's unban request & reason to Admins and Moderators."""
    if message.from_user is None or message.bot is None:
        await state.clear()
        return
    reason = (message.text or "").strip()
    if not reason:
        await message.answer("Please enter a valid reason:")
        return
    await state.clear()

    staff = await repo.list_staff_users()
    recipients = set(admin_ids) | {u.telegram_user_id for u in staff}
    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Unban User",
                    callback_data=f"adm:ban:{message.from_user.id}:0",
                ),
                InlineKeyboardButton(
                    text="❌ Reject",
                    callback_data=f"adm:unban_reject:{message.from_user.id}",
                ),
            ]
        ]
    )
    uname = (
        f"@{html.escape(message.from_user.username)}"
        if message.from_user.username
        else "N/A"
    )
    for staff_id in recipients:
        if staff_id == message.from_user.id:
            continue
        try:
            await message.bot.send_message(
                staff_id,
                f"🙏 <b>Unban Request</b>\n"
                f"• User: {html.escape(message.from_user.full_name)} ({uname})\n"
                f"• ID: <code>{message.from_user.id}</code>\n"
                f"• Reason: {html.escape(reason[:500])}",
                parse_mode="HTML",
                reply_markup=kb,
            )
        except Exception as exc:
            logging.getLogger(__name__).warning("Unban forward failed: %s", exc)
    await message.answer("✅ Your unban request has been sent to the administrators.")


@router.message(AdminStates.plan_waiting_new)
async def apply_new_plan_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    parts = (message.text or "").strip().split()
    if len(parts) < 3 or not parts[1].isdigit() or not parts[2].isdigit():
        await message.answer(
            "Invalid format. Example: <code>ULTRA 30 10 1 1</code>", parse_mode="HTML"
        )
        return
    code = parts[0].upper()
    if not code.replace("_", "").isalnum() or len(code) > 20:
        await message.answer("Plan CODE must be 1–20 alphanumeric/underscore chars.")
        return
    max_acc = max(1, int(parts[1]))
    max_jobs = max(1, int(parts[2]))
    allow_ssh = parts[3] == "1" if len(parts) > 3 else True
    allow_kv = parts[4] == "1" if len(parts) > 4 else True
    await state.clear()
    saved = await account_service.save_plan(
        PlanConfig(
            name=code,
            display_name=f"💎 {code}",
            max_accounts=max_acc,
            max_concurrent_jobs=max_jobs,
            allow_ssh_terminal=allow_ssh,
            allow_key_vault=allow_kv,
        )
    )
    text, kb = _render_plan_detail(saved, notice=f"✅ Created/Updated plan <b>{code}</b>.")
    await message.answer(text, parse_mode="HTML", reply_markup=kb)


@router.message(AdminStates.plan_waiting_edit)
async def apply_edit_plan_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    account_service: AccountService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    data = await state.get_data()
    pname = data["edit_plan_name"]
    field_name = data["edit_plan_field"]
    raw = (message.text or "").strip()
    pl = await repo.get_plan(pname)
    if pl is None:
        await state.clear()
        await message.answer("Plan no longer exists.")
        return
    if field_name in ("acc", "jobs", "interval"):
        min_allowed = 0 if field_name == "interval" else 1
        if not raw.isdigit() or int(raw) < min_allowed:
            await message.answer(f"Enter an integer (>= {min_allowed}):")
            return
        val = int(raw)
        updated = PlanConfig(
            name=pl.name,
            display_name=pl.display_name,
            max_accounts=val if field_name == "acc" else pl.max_accounts,
            max_concurrent_jobs=val if field_name == "jobs" else pl.max_concurrent_jobs,
            allow_ssh_terminal=pl.allow_ssh_terminal,
            allow_key_vault=pl.allow_key_vault,
            min_hunt_interval_seconds=(
                val if field_name == "interval" else pl.min_hunt_interval_seconds
            ),
            description=pl.description,
            is_system=pl.is_system,
        )
    else:
        if not raw or len(raw) > 32:
            await message.answer("Display name must be 1–32 characters:")
            return
        updated = PlanConfig(
            name=pl.name,
            display_name=raw,
            max_accounts=pl.max_accounts,
            max_concurrent_jobs=pl.max_concurrent_jobs,
            allow_ssh_terminal=pl.allow_ssh_terminal,
            allow_key_vault=pl.allow_key_vault,
            min_hunt_interval_seconds=pl.min_hunt_interval_seconds,
            description=pl.description,
            is_system=pl.is_system,
        )
    await state.clear()
    saved = await account_service.save_plan(updated)
    text, kb = _render_plan_detail(saved, notice=f"✅ Updated plan <b>{pname}</b>.")
    await message.answer(text, parse_mode="HTML", reply_markup=kb)


@router.message(AdminStates.waiting_user_search)
async def apply_user_search_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) is None
    ):
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw or raw in ("/cancel", "/exit"):
        await state.clear()
        await message.answer("User search cancelled.")
        return

    matched = await repo.search_users(raw, limit=100)
    visible = [
        u
        for u in matched
        if u.telegram_user_id not in admin_ids
        or u.telegram_user_id == message.from_user.id
    ]
    await state.update_data(search_uids=[u.telegram_user_id for u in visible])
    await state.set_state(None)

    if not visible:
        await message.answer(
            "No matching users found.",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="🔍 Search Again", callback_data="adm:user_search"
                        ),
                        InlineKeyboardButton(text="⬅️ Back to Users", callback_data="adm:users:0"),
                    ]
                ]
            ),
        )
        return

    await message.answer(
        f"<b>🔍 Search Results ({len(visible)})</b>\n"
        "Tap any user to inspect/edit, or use batch Ban/Unban below:",
        parse_mode="HTML",
        reply_markup=_build_user_search_markup(visible, admin_ids, page=0),
    )


def _build_user_search_markup(
    visible: list[User],
    admin_ids: FrozenSet[int],
    page: int = 0,
    page_size: int = 8,
) -> InlineKeyboardMarkup:
    total_pages = max(1, (len(visible) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    rows: list[list[InlineKeyboardButton]] = []
    for u in visible[page * page_size : (page + 1) * page_size]:
        icon = "🚫" if u.is_banned else ("👑" if u.is_admin else "👤")
        uname = f"@{u.username}" if u.username else str(u.telegram_user_id)
        plan_lbl = TierPolicy.for_user(u, is_superadmin=(u.telegram_user_id in admin_ids)).plan_name
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{icon} {uname} ({u.telegram_user_id}) · {plan_lbl}",
                    callback_data=f"adm:user:{u.telegram_user_id}",
                )
            ]
        )
    nav: list[InlineKeyboardButton] = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"adm:usearch:{page - 1}"))
    if page + 1 < total_pages:
        nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"adm:usearch:{page + 1}"))
    if nav:
        rows.append(nav)
    non_super = [u for u in visible if u.telegram_user_id not in admin_ids]
    if non_super:
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🚫 Ban Matched ({len(non_super)})",
                    callback_data="adm:batch_ban:1",
                ),
                InlineKeyboardButton(
                    text=f"✅ Unban Matched ({len(non_super)})",
                    callback_data="adm:batch_ban:0",
                ),
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(text="🔍 New Search", callback_data="adm:user_search"),
            InlineKeyboardButton(text="⬅️ Back to Users", callback_data="adm:users:0"),
        ]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


@router.message(AdminStates.bk_waiting_restore_file)
async def receive_restore_file_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    if message.document is None:
        await message.answer(
            "Please send a valid <code>.tar.gz</code> backup file:", parse_mode="HTML"
        )
        return
    fname = message.document.file_name or "backup.tar.gz"
    await state.update_data(
        pending_restore_file_id=message.document.file_id,
        pending_restore_fname=fname,
        pending_restore_chat_id=message.chat.id,
        pending_restore_msg_id=message.message_id,
    )
    await state.set_state(None)
    await message.answer(
        f"⚠️ <b>Confirm Restore from Telegram File</b>\n\n"
        f"Restore database &amp; settings from <code>{html.escape(fname)}</code>?\n"
        f"<i>(Current DB will be backed up to .pre_restore.bak before overwriting.)</i>",
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="✅ Confirm Restore", callback_data="adm:bk_dorestore_file"
                    ),
                    InlineKeyboardButton(text="❌ Cancel", callback_data="adm:backups"),
                ]
            ]
        ),
    )


@router.message(AdminStates.waiting_bot_name)
async def apply_bot_name_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    name = (message.text or "").strip()
    if not name or len(name) > 64:
        await message.answer("Bot Name must be 1–64 characters (or /cancel):")
        return
    await state.clear()
    if message.bot is not None:
        try:
            await dynamic_config.set_setting("bot_name", name)
            await message.bot.set_my_name(name=name)
            await message.answer(
                f"✅ Updated Bot Name to <b>{html.escape(name)}</b>.", parse_mode="HTML"
            )
        except Exception as exc:
            await message.answer(f"❌ Failed to update Bot Name: {html.escape(str(exc))}")


@router.message(AdminStates.waiting_bot_desc)
async def apply_bot_desc_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    desc = (message.text or "").strip()
    if desc.lower() == "/empty":
        desc = ""
    if len(desc) > 512:
        await message.answer("Description must be at most 512 characters (or /cancel):")
        return
    await state.clear()
    if message.bot is not None:
        try:
            await dynamic_config.set_setting("bot_description", desc)
            await message.bot.set_my_description(description=desc)
            await message.answer("✅ Updated Bot Description.")
        except Exception as exc:
            await message.answer(f"❌ Failed to update Bot Description: {html.escape(str(exc))}")


@router.message(AdminStates.waiting_bot_short_desc)
async def apply_bot_short_desc_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    dynamic_config: DynamicConfigService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    short_desc = (message.text or "").strip()
    if short_desc.lower() == "/empty":
        short_desc = ""
    if len(short_desc) > 120:
        await message.answer("Short Description must be at most 120 characters (or /cancel):")
        return
    await state.clear()
    if message.bot is not None:
        try:
            await dynamic_config.set_setting("bot_short_description", short_desc)
            await message.bot.set_my_short_description(short_description=short_desc)
            await message.answer("✅ Updated Bot Short Description.")
        except Exception as exc:
            await message.answer(
                f"❌ Failed to update Bot Short Description: {html.escape(str(exc))}"
            )


@router.message(AdminStates.bk_waiting_keep_n)
async def apply_bk_keep_n_fsm(
    message: Message,
    state: FSMContext,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    backup_service: BackupService,
) -> None:
    if (
        message.from_user is None
        or await _get_staff_role(message.from_user.id, admin_ids, repo) != UserRole.ADMIN
    ):
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit():
        await message.answer("Enter a non-negative integer (0 = unlimited, or /cancel):")
        return
    keep_n = int(raw)
    data = await state.get_data()
    tid = str(data.get("bk_keep_tid") or "")
    await state.clear()
    await backup_service.update_keep_last_n(tid, keep_n)
    await message.answer(
        f"✅ Updated retention limit to <b>{keep_n if keep_n > 0 else 'Unlimited'}</b>.",
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="⬅️ Back to Stream", callback_data=f"adm:bk_view:{tid}")]
            ]
        ),
    )
