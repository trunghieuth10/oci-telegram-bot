"""Interactive sniper wizard, job control panel, and live telemetry routers."""

from __future__ import annotations

import base64
import html
import io
import logging
from datetime import datetime
from typing import FrozenSet, List
from zoneinfo import ZoneInfo

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from oci_bot.application.services import AccountService, SniperEngine, SshKeyVaultService
from oci_bot.domain.models import (
    CLOUD_INIT_PRESETS,
    AdvancedLaunchOptions,
    AlwaysFreePolicy,
    DomainError,
    FeatureLockedError,
    HuntJob,
    ShapeConfig,
    UserRole,
    chunk_log_lines,
)
from oci_bot.infrastructure.db.repository import SqliteRepository
from oci_bot.infrastructure.oci.client import OciError
from oci_bot.infrastructure.ssh.session_manager import (
    SshSessionManager,
    generate_ephemeral_ed25519_keypair,
)
from oci_bot.presentation.keyboards.inline import (
    build_interval_presets_keyboard,
    build_job_control_keyboard,
    build_jobs_keyboard,
    build_log_keyboard,
    build_report_presets_keyboard,
)
from oci_bot.presentation.menu import get_bot_identity
from oci_bot.presentation.middlewares.rate_limit import RuntimeState, send_single_panel

router = Router(name="sniper")


class HuntWizardStates(StatesGroup):
    """FSM states for dynamic OCI account, shape, image, and subnet selection."""

    choosing_account = State()
    choosing_ad = State()
    choosing_shape = State()
    entering_flex_specs = State()
    choosing_image = State()
    choosing_subnet = State()
    waiting_count = State()
    waiting_display_name = State()
    choosing_cloud_init = State()
    waiting_custom_cloud_init = State()
    waiting_ssh_key = State()
    waiting_gen_key_name = State()


class EditJobStates(StatesGroup):
    """FSM states for editing an existing sniper job via inline buttons."""

    waiting_new_name = State()
    waiting_new_shape = State()
    waiting_custom_interval = State()
    waiting_custom_report = State()
    waiting_log_lines = State()



def _format_shape_label(shape_dict: dict[str, object]) -> str:
    name = str(shape_dict["shape"])
    proc = str(shape_dict.get("processor_description") or "")
    is_arm = ".A1." in name or ".A2." in name or "Ampere" in proc
    arch = "ARM64" if is_arm else "x86_64"
    is_free = name in (AlwaysFreePolicy.FREE_ARM_SHAPE, AlwaysFreePolicy.FREE_MICRO_SHAPE)
    tier = "🆓 Free" if is_free else "💳 Paid"
    if name == AlwaysFreePolicy.FREE_ARM_SHAPE:
        spec = "Ampere · max 2C/12G"
    elif name == AlwaysFreePolicy.FREE_MICRO_SHAPE:
        spec = "AMD · 1/8C/1G"
    elif proc:
        spec = proc[:22]
    else:
        spec = "Flex" if shape_dict.get("is_flexible") else "Fixed"
    return f"{tier} · {name} [{arch} | {spec}]"


async def _track_msg(state: FSMContext, *msg_ids: int | None) -> None:
    data = await state.get_data()
    tracked = list(data.get("wizard_msg_ids", []))
    for mid in msg_ids:
        if mid is not None and mid not in tracked:
            tracked.append(mid)
    await state.update_data(wizard_msg_ids=tracked)


async def _cleanup_wizard_messages(message: Message | None, msg_ids: list[int]) -> None:
    if message is None or message.bot is None:
        return
    chat_id = message.chat.id
    for mid in msg_ids:
        try:
            await message.bot.delete_message(chat_id=chat_id, message_id=mid)
        except Exception as exc:
            logging.getLogger(__name__).debug("Could not delete wizard msg %s: %s", mid, exc)



async def _prompt_cloud_init(message: Message | None, state: FSMContext) -> None:
    await state.set_state(HuntWizardStates.choosing_cloud_init)
    if message is None:
        return
    items = (
        [("⏭️ Skip (No Cloud-Init)", "hunt:ci:none")]
        + [(label, f"hunt:ci:{key}") for key, (label, _) in CLOUD_INIT_PRESETS.items()]
        + [("📝 Paste Custom Script", "hunt:ci:custom")]
    )
    sent = await message.answer(
        "Optional: Select a Cloud-Init auto-bootstrap script to run on first boot:",
        reply_markup=_inline_rows(items),
    )
    await _track_msg(state, sent.message_id)


def _build_advanced_from_state(data: dict) -> AdvancedLaunchOptions | None:
    script = data.get("cloud_init_script")
    if not script:
        return None
    b64 = base64.b64encode(str(script).encode("utf-8")).decode("ascii")
    return AdvancedLaunchOptions(custom_metadata={"user_data": b64})


async def _build_hunt_ssh_keyboard(
    user_id: int, key_vault: SshKeyVaultService, page: int = 0, page_size: int = 6
) -> InlineKeyboardMarkup:
    try:
        vault_keys = await key_vault.list_keys(user_id)
    except FeatureLockedError:
        vault_keys = []
    total_pages = max(1, (len(vault_keys) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    rows: List[List[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=f"🔑 Vault: {k.name} [{k.key_type}]",
                callback_data=f"hunt:ssh:vault:{k.id}",
            )
        ]
        for k in vault_keys[page * page_size : (page + 1) * page_size]
    ]
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"hunt:kvpage:{page - 1}"))
    if page + 1 < total_pages:
        nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"hunt:kvpage:{page + 1}"))
    if nav:
        rows.append(nav)
    rows.append(
        [InlineKeyboardButton(text="✨ Generate Ephemeral SSH Key", callback_data="hunt:ssh:gen")]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _inline_rows(items: List[tuple[str, str]]) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text=label, callback_data=cb)] for label, cb in items
        ]
    )


def _paginated_hunt_keyboard(
    items: List[tuple[str, str]],
    page_prefix: str,
    page: int = 0,
    page_size: int = 8,
    top_item: tuple[str, str] | None = None,
) -> InlineKeyboardMarkup:
    total_pages = max(1, (len(items) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    rows: List[List[InlineKeyboardButton]] = []
    if top_item is not None:
        rows.append([InlineKeyboardButton(text=top_item[0], callback_data=top_item[1])])
    for label, cb in items[page * page_size : (page + 1) * page_size]:
        rows.append([InlineKeyboardButton(text=label, callback_data=cb)])
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"{page_prefix}:{page - 1}"))
    if page + 1 < total_pages:
        nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"{page_prefix}:{page + 1}"))
    if nav:
        rows.append(nav)
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _format_job_panel(job: HuntJob, status_entry: dict[str, str] | None = None) -> str:
    interval = status_entry["interval"] if status_entry else "default"
    rate_limits = status_entry["rate_limits"] if status_entry else "0"
    uptime = status_entry["uptime"] if status_entry else "N/A"
    report_sec = status_entry["report_sec"] if status_entry else "3600"
    report_label = "Off" if report_sec == "0" else f"{int(report_sec) // 60}m"
    ad_label = (
        "🔄 Auto (All ADs Round-Robin)"
        if job.availability_domain == "AUTO_ALL"
        else job.availability_domain
    )
    return (
        f"Job Control Panel: {job.display_name}\n"
        f"- State: {job.status.value}\n"
        f"- Shape: {job.shape} ({job.ocpus} OCPU / {job.memory_gb} GB RAM)\n"
        f"- AD: {ad_label}\n"
        f"- Attempts: {job.attempts} | 429 Limits: {rate_limits}\n"
        f"- Retry Interval: {interval} (jitter) | Report: {report_label}\n"
        f"- Last Result: {job.last_error or ('Provisioned' if job.instance_id else 'Running')}\n"
        f"- Uptime: {uptime}"
        + (f"\n- Public IP: {job.public_ip}" if job.public_ip else "")
    )


@router.message(Command("help"))
@router.message(F.text == "❓ Help")
async def show_help(
    message: Message,
    admin_ids: FrozenSet[int],
    repo: SqliteRepository,
    runtime_state: RuntimeState | None = None,
    dynamic_config: object | None = None,
) -> None:
    """Show full command guide tailored to the caller's role (User / Mod / Admin)."""
    role = UserRole.USER
    if message.from_user is not None:
        uid = message.from_user.id
        if uid in admin_ids:
            role = UserRole.ADMIN
        else:
            db_user = await repo.get_user(uid)
            if db_user is not None:
                role = UserRole.ADMIN if db_user.is_admin else db_user.role

    lines = [
        f"<b>📖 {html.escape(get_bot_identity(dynamic_config)[0])} Command Guide</b>\n",
        "<b>👤 User Commands:</b>",
        "• /start — Show Telegram profile, role, quotas &amp; sync menu",
        "• /register — Step-by-step Oracle Cloud signup &amp; API key guide",
        "• /connect — Link an OCI account (paste config block or upload .pem)",
        "• /accounts — Switch active OCI profile or disconnect an account",
        "• /instances — View VMs, uptime, CPU/RAM/Net/Disk performance, VNICs &amp; SSH",
        "• /hunt — Launch concurrent Always Free instance sniper jobs",
        "• /tasks — Manage sniper jobs (Pause, Resume, Edit, Logs, Delete)",
        "• /vault — Encrypted SSH Key Vault (generate, upload, passphrase lock)",
        "• /upgrade — View FREE/PRO/VIP plans &amp; request upgrade",
        "• /cancel — Cancel any active input wizard",
        "• /help — Show this command guide",
    ]
    if role == UserRole.MODERATOR:
        lines.extend(
            [
                "\n<b>🛡️ Moderator Commands:</b>",
                "• /admin — Open Moderator panel (manage users, stats &amp; broadcast)",
                "• /status — View host server CPU, RAM, disk, uptime &amp; backups",
                "• /log — View host server application logs (+15 lines / refresh)",
                "• /grant <code>&lt;id&gt; &lt;tier&gt; [days]</code> — Grant FREE/PRO/VIP plan",
                "• /ban <code>&lt;id&gt;</code> / /unban <code>&lt;id&gt;</code> — "
                "Suspend or restore user",
                "• /broadcast <code>&lt;text&gt;</code> — Send announcement to active users",
            ]
        )
    elif role == UserRole.ADMIN:
        lines.extend(
            [
                "\n<b>👑 Admin Commands:</b>",
                "• /admin — Full panel (Users, Roles, Software Config, Backups, OCI Console)",
                "• /status — View host server CPU, RAM, disk, uptime &amp; backups",
                "• /log — View host server application logs (+15 lines / refresh)",
                "• /grant <code>&lt;id&gt; &lt;tier&gt; [days]</code> — Grant FREE/PRO/VIP plan",
                "• /ban <code>&lt;id&gt;</code> / /unban <code>&lt;id&gt;</code> — "
                "Suspend or restore user",
                "• /broadcast <code>&lt;text&gt;</code> — Send announcement to all active users",
            ]
        )

    await send_single_panel(
        message,
        runtime_state,
        "help",
        "\n".join(lines),
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")]]
        ),
    )


@router.message(Command("hunt"))
@router.message(F.text == "🚀 Hunt VM")
async def start_hunt_wizard(
    message: Message,
    state: FSMContext,
    account_service: AccountService,
    sniper_engine: SniperEngine,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Step 1: List the user's OCI profiles and ask them to pick one."""
    if message.from_user is None:
        return
    accounts = await account_service.list_accounts(message.from_user.id)
    if not accounts:
        await message.answer("No OCI profiles linked yet. Use /connect first.")
        return

    await state.clear()
    await state.set_state(HuntWizardStates.choosing_account)
    templates = await sniper_engine.list_templates(message.from_user.id)
    if templates:
        rows: list[list[InlineKeyboardButton]] = [
            [
                InlineKeyboardButton(
                    text=f"⚡ {t.name} ({t.shape} · {t.ocpus}C/{t.memory_gb}G)",
                    callback_data=f"hunt:tpl_run:{t.id}",
                ),
                InlineKeyboardButton(text="🗑️", callback_data=f"hunt:tpl_del:{t.id}"),
            ]
            for t in templates[:8]
        ]
        rows.append([InlineKeyboardButton(text="🆕 New Hunt Wizard", callback_data="hunt:new_wiz")])
        sent = await send_single_panel(
            message,
            runtime_state,
            "hunt",
            "<b>Saved Hunt Templates</b> (1-Tap Launch) or start a new wizard:",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
        )
        await _track_msg(state, message.message_id, sent.message_id)
        return
    buttons = [
        (
            f"{'💳' if acc.allow_paid else '🆓'} {acc.profile_name} ({acc.region})",
            f"hunt:acc:{acc.id}",
        )
        for acc in accounts
    ]
    sent = await send_single_panel(
        message,
        runtime_state,
        "hunt",
        "Step 1/8 - Select the OCI account profile to use:",
        reply_markup=_inline_rows(buttons),
    )
    await _track_msg(state, message.message_id, sent.message_id)


@router.callback_query(F.data == "hunt:new_wiz")
async def start_new_hunt_wizard_cb(
    callback: CallbackQuery, state: FSMContext, account_service: AccountService
) -> None:
    if callback.from_user is None:
        return
    accounts = await account_service.list_accounts(callback.from_user.id)
    await state.set_state(HuntWizardStates.choosing_account)
    buttons = [
        (
            f"{'💳' if acc.allow_paid else '🆓'} {acc.profile_name} ({acc.region})",
            f"hunt:acc:{acc.id}",
        )
        for acc in accounts
    ]
    await callback.answer()
    if callback.message is not None:
        await callback.message.edit_text(
            "Step 1/8 - Select the OCI account profile to use:",
            reply_markup=_inline_rows(buttons),
        )


@router.callback_query(F.data.startswith("hunt:tpl_run:"))
async def run_hunt_template_cb(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    tpl_id = callback.data.split(":", maxsplit=2)[2]
    try:
        jobs = await sniper_engine.launch_from_template(callback.from_user.id, tpl_id, count=1)
        await state.clear()
        await callback.answer("Launched from template!")
        if callback.message is not None and jobs:
            entries = await sniper_engine.get_status_report(callback.from_user.id)
            entry = next((e for e in entries if e["id"] == jobs[0].id), None)
            await callback.message.edit_text(
                _format_job_panel(jobs[0], entry),
                reply_markup=build_job_control_keyboard(jobs[0]),
            )
    except (DomainError, OciError, ValueError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.callback_query(F.data.startswith("hunt:tpl_del:"))
async def delete_hunt_template_cb(
    callback: CallbackQuery, sniper_engine: SniperEngine
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    tpl_id = callback.data.split(":", maxsplit=2)[2]
    await sniper_engine.delete_template(callback.from_user.id, tpl_id)
    await callback.answer("Template deleted.")
    templates = await sniper_engine.list_templates(callback.from_user.id)
    if callback.message is not None:
        if not templates:
            await callback.message.edit_text(
                "All templates deleted. Tap /hunt to start a new wizard."
            )
            return
        rows = [
            [
                InlineKeyboardButton(
                    text=f"⚡ {t.name} ({t.shape} · {t.ocpus}C/{t.memory_gb}G)",
                    callback_data=f"hunt:tpl_run:{t.id}",
                ),
                InlineKeyboardButton(text="🗑️", callback_data=f"hunt:tpl_del:{t.id}"),
            ]
            for t in templates[:8]
        ]
        rows.append([InlineKeyboardButton(text="🆕 New Hunt Wizard", callback_data="hunt:new_wiz")])
        await callback.message.edit_reply_markup(
            reply_markup=InlineKeyboardMarkup(inline_keyboard=rows)
        )


@router.message(Command("analytics"))
@router.message(F.text == "📈 Analytics")
async def cmd_analytics(
    message: Message,
    sniper_engine: SniperEngine,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Show sniper success rate statistics for the calling user."""
    if message.from_user is None:
        return
    a = await sniper_engine.get_analytics(telegram_user_id=message.from_user.id)
    lines = [
        "<b>📈 Your Sniper Analytics</b>",
        f"• Total Jobs: <b>{a.total_jobs}</b> (Success Rate: <b>{a.success_rate_pct}%</b>)",
        f"• Succeeded: <b>{a.succeeded_jobs}</b> | Active: <b>{a.running_jobs}</b> | "
        f"Stopped/Failed: <b>{a.failed_or_cancelled}</b>",
    ]
    if a.by_shape:
        lines.append("\n<b>By Shape (Succeeded / Total):</b>")
        for shp, (tot, suc) in list(a.by_shape.items())[:6]:
            lines.append(f"• <code>{html.escape(shp)}</code>: {suc}/{tot}")
    if a.by_ad:
        lines.append("\n<b>By AD (Succeeded / Total):</b>")
        for ad_k, (tot, suc) in list(a.by_ad.items())[:6]:
            lines.append(f"• <code>{html.escape(ad_k)}</code>: {suc}/{tot}")
    if a.best_hours:
        hrs = ", ".join(f"{h:02d}:00 ({cnt})" for h, cnt in a.best_hours)
        lines.append(f"\n<b>Top Provisioning Hours:</b> {hrs}")
    await send_single_panel(
        message,
        runtime_state,
        "analytics",
        "\n".join(lines),
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")]]
        ),
    )


@router.callback_query(HuntWizardStates.choosing_account, F.data.startswith("hunt:acc:"))
async def handle_account_choice(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Step 2: Fetch Availability Domains from the selected OCI account."""
    if callback.from_user is None or callback.data is None:
        return
    account_id = callback.data.split(":", maxsplit=2)[2]
    await state.update_data(account_id=account_id)
    await callback.answer("Fetching Availability Domains...")
    wait_msg = (
        await callback.message.answer("⏳ Fetching Availability Domains, please wait...")
        if callback.message is not None
        else None
    )

    try:
        ads = await sniper_engine.discover_availability_domains(callback.from_user.id, account_id)
    except (DomainError, OciError) as exc:
        await state.clear()
        if wait_msg is not None:
            await wait_msg.edit_text(f"Failed to fetch ADs: {exc}")
        return

    await state.update_data(ads=ads)
    await state.set_state(HuntWizardStates.choosing_ad)
    buttons = [("✨ Auto (Round-Robin across all ADs)", "hunt:ad:auto")] + [
        (f"📍 {ad}", f"hunt:ad:{idx}") for idx, ad in enumerate(ads)
    ]
    if wait_msg is not None:
        await wait_msg.edit_text(
            "Step 2/8 - Select Availability Domain:",
            reply_markup=_inline_rows(buttons),
        )
        await _track_msg(state, wait_msg.message_id)


@router.callback_query(HuntWizardStates.choosing_ad, F.data.startswith("hunt:ad:"))
async def handle_ad_choice(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Step 3: Fetch available compute shapes from OCI."""
    if callback.from_user is None or callback.data is None:
        return
    choice = callback.data.split(":", maxsplit=2)[2]
    data = await state.get_data()
    ads: List[str] = data.get("ads", [])
    selected_ad = None if choice == "auto" else ads[int(choice)]
    await state.update_data(availability_domain=selected_ad)
    await callback.answer("Fetching available shapes...")
    wait_msg = (
        await callback.message.answer("⏳ Fetching compute shapes, please wait...")
        if callback.message is not None
        else None
    )

    try:
        shapes = await sniper_engine.discover_shapes(
            callback.from_user.id, data["account_id"], availability_domain=selected_ad
        )
    except (DomainError, OciError) as exc:
        await state.clear()
        if wait_msg is not None:
            await wait_msg.edit_text(f"Failed to fetch shapes: {exc}")
        return

    shape_list = [
        {
            "shape": s.shape,
            "is_flexible": s.is_flexible,
            "max_ocpus": s.max_ocpus,
            "max_memory_gb": s.max_memory_gb,
            "processor_description": s.processor_description,
        }
        for s in shapes
    ]
    await state.update_data(shapes=shape_list)
    await state.set_state(HuntWizardStates.choosing_shape)
    buttons = [(_format_shape_label(s), f"hunt:shape:{idx}") for idx, s in enumerate(shape_list)]
    if wait_msg is not None:
        await wait_msg.edit_text(
            "Step 3/8 - Select Compute Shape (Tier · Name [Arch | CPU]):",
            reply_markup=_paginated_hunt_keyboard(buttons, "hunt:spage", page=0),
        )
        await _track_msg(state, wait_msg.message_id)


@router.callback_query(HuntWizardStates.choosing_shape, F.data.startswith("hunt:spage:"))
async def handle_shape_page(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.data is None or callback.message is None:
        return
    page_str = callback.data.split(":", maxsplit=2)[2]
    page = int(page_str) if page_str.isdigit() else 0
    data = await state.get_data()
    shape_list = data.get("shapes", [])
    buttons = [(_format_shape_label(s), f"hunt:shape:{idx}") for idx, s in enumerate(shape_list)]
    await callback.answer()
    await callback.message.edit_reply_markup(
        reply_markup=_paginated_hunt_keyboard(buttons, "hunt:spage", page=page)
    )


@router.callback_query(HuntWizardStates.choosing_shape, F.data.startswith("hunt:shape:"))
async def handle_shape_choice(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Step 4: Configure OCPU/RAM for Flex shapes or proceed to OS image discovery."""
    if callback.from_user is None or callback.data is None:
        return
    idx = int(callback.data.split(":", maxsplit=2)[2])
    data = await state.get_data()
    selected = data["shapes"][idx]
    await state.update_data(shape=selected["shape"], is_flexible=selected["is_flexible"])
    await callback.answer()

    if selected["is_flexible"]:
        await state.set_state(HuntWizardStates.entering_flex_specs)
        if callback.message is not None:
            sent = await callback.message.answer(
                f"Selected {selected['shape']}.\n"
                "Enter 'OCPU RAM_GB BOOT_GB' separated by spaces (e.g., '2 12 50' for Free Tier):\n"
                    "💡 Quick: /cancel"
            )
            await _track_msg(state, sent.message_id)
    else:
        await state.update_data(ocpus=1.0, memory_gb=1.0, boot_volume_gb=50)
        await _prompt_images(callback.message, callback.from_user.id, state, sniper_engine)


@router.message(HuntWizardStates.entering_flex_specs)
async def handle_flex_specs(
    message: Message, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Parse OCPU, RAM, and Boot Volume size, then fetch compatible OS images."""
    if message.from_user is None:
        return
    parts = (message.text or "").strip().split()
    if len(parts) != 3:
        await message.answer("Please enter 3 numbers: OCPU RAM_GB BOOT_GB (e.g., 2 12 50):")
        return
    try:
        ocpus, memory_gb, boot_gb = float(parts[0]), float(parts[1]), int(parts[2])
    except ValueError:
        await message.answer("Invalid numbers. Example: 2 12 50")
        return

    await _track_msg(state, message.message_id)
    await state.update_data(ocpus=ocpus, memory_gb=memory_gb, boot_volume_gb=boot_gb)
    await _prompt_images(message, message.from_user.id, state, sniper_engine)


async def _prompt_images(
    message: Message | None, user_id: int, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    data = await state.get_data()
    wait_msg = (
        await message.answer("⏳ Fetching compatible OS images, please wait...")
        if message is not None
        else None
    )
    try:
        images = await sniper_engine.discover_images(user_id, data["account_id"], data["shape"])
    except (DomainError, OciError) as exc:
        await state.clear()
        if wait_msg is not None:
            await wait_msg.edit_text(f"Failed to fetch OS images: {exc}")
        return

    img_list = [
        {"id": img.image_id, "label": f"{img.operating_system} {img.operating_system_version}"}
        for img in images
    ]
    await state.update_data(images=img_list)
    await state.set_state(HuntWizardStates.choosing_image)
    buttons = [(f"💿 {item['label']}", f"hunt:img:{idx}") for idx, item in enumerate(img_list)]
    if wait_msg is not None:
        await wait_msg.edit_text(
            "Step 4/8 - Select OS Image:",
            reply_markup=_paginated_hunt_keyboard(
                buttons,
                "hunt:ipage",
                page=0,
                top_item=("✨ Auto (Latest Canonical Ubuntu)", "hunt:img:auto"),
            ),
        )
        await _track_msg(state, wait_msg.message_id)


@router.callback_query(HuntWizardStates.choosing_image, F.data.startswith("hunt:ipage:"))
async def handle_image_page(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.data is None or callback.message is None:
        return
    page_str = callback.data.split(":", maxsplit=2)[2]
    page = int(page_str) if page_str.isdigit() else 0
    data = await state.get_data()
    img_list = data.get("images", [])
    buttons = [(f"💿 {item['label']}", f"hunt:img:{idx}") for idx, item in enumerate(img_list)]
    await callback.answer()
    await callback.message.edit_reply_markup(
        reply_markup=_paginated_hunt_keyboard(
            buttons,
            "hunt:ipage",
            page=page,
            top_item=("✨ Auto (Latest Canonical Ubuntu)", "hunt:img:auto"),
        )
    )


@router.callback_query(HuntWizardStates.choosing_image, F.data.startswith("hunt:img:"))
async def handle_image_choice(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Step 5: Fetch existing subnets from OCI."""
    if callback.from_user is None or callback.data is None:
        return
    choice = callback.data.split(":", maxsplit=2)[2]
    data = await state.get_data()
    images = data.get("images", [])
    image_id = None if choice == "auto" else images[int(choice)]["id"]
    await state.update_data(image_id=image_id)
    await callback.answer("Fetching subnets...")
    wait_msg = (
        await callback.message.answer("⏳ Fetching network subnets, please wait...")
        if callback.message is not None
        else None
    )

    try:
        subnets = await sniper_engine.discover_subnets(callback.from_user.id, data["account_id"])
    except (DomainError, OciError) as exc:
        await state.clear()
        if wait_msg is not None:
            await wait_msg.edit_text(f"Failed to fetch subnets: {exc}")
        return

    subnet_list = [
        {
            "id": s.subnet_id,
            "label": (
                f"{s.display_name} ({s.cidr_block}) "
                f"[{'Public' if s.is_public else 'Private'}]"
            ),
        }
        for s in subnets
    ]
    await state.update_data(subnets=subnet_list)
    await state.set_state(HuntWizardStates.choosing_subnet)
    buttons = [(f"🌐 {item['label']}", f"hunt:sub:{idx}") for idx, item in enumerate(subnet_list)]
    if wait_msg is not None:
        await wait_msg.edit_text(
            "Step 5/8 - Select Network Subnet:",
            reply_markup=_paginated_hunt_keyboard(
                buttons,
                "hunt:subpage",
                page=0,
                top_item=("✨ Auto (Use or Create Public VCN/Subnet)", "hunt:sub:auto"),
            ),
        )
        await _track_msg(state, wait_msg.message_id)


@router.callback_query(HuntWizardStates.choosing_subnet, F.data.startswith("hunt:subpage:"))
async def handle_subnet_page(callback: CallbackQuery, state: FSMContext) -> None:
    if callback.data is None or callback.message is None:
        return
    page_str = callback.data.split(":", maxsplit=2)[2]
    page = int(page_str) if page_str.isdigit() else 0
    data = await state.get_data()
    subnet_list = data.get("subnets", [])
    buttons = [(f"🌐 {item['label']}", f"hunt:sub:{idx}") for idx, item in enumerate(subnet_list)]
    await callback.answer()
    await callback.message.edit_reply_markup(
        reply_markup=_paginated_hunt_keyboard(
            buttons,
            "hunt:subpage",
            page=page,
            top_item=("✨ Auto (Use or Create Public VCN/Subnet)", "hunt:sub:auto"),
        )
    )


@router.callback_query(HuntWizardStates.choosing_subnet, F.data.startswith("hunt:sub:"))
async def handle_subnet_choice(callback: CallbackQuery, state: FSMContext) -> None:
    """Step 6a: Store selected subnet and ask for concurrent instance count."""
    if callback.data is None:
        return
    choice = callback.data.split(":", maxsplit=2)[2]
    data = await state.get_data()
    subnets = data.get("subnets", [])
    subnet_id = None if choice == "auto" else subnets[int(choice)]["id"]
    await state.update_data(subnet_id=subnet_id)
    await state.set_state(HuntWizardStates.waiting_count)
    await callback.answer()
    if callback.message is not None:
        sent = await callback.message.answer(
            "Step 6/8 - How many concurrent instances do you want to create/hunt? (1–5)\n"
            "Tap a quick button below or type any number (1–5):",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(text="1️⃣ 1 Instance", callback_data="hunt:cnt:1"),
                        InlineKeyboardButton(text="2️⃣ 2 Instances", callback_data="hunt:cnt:2"),
                    ]
                ]
            ),
        )
        await _track_msg(state, sent.message_id)


@router.callback_query(HuntWizardStates.waiting_count, F.data.startswith("hunt:cnt:"))
async def pick_count_button(callback: CallbackQuery, state: FSMContext) -> None:
    """Handle quick 1 or 2 concurrent instance selection."""
    if callback.data is None:
        return
    cnt = int(callback.data.split(":", maxsplit=2)[2])
    await state.update_data(count=cnt)
    await state.set_state(HuntWizardStates.waiting_display_name)
    await callback.answer(f"Selected {cnt}")
    if callback.message is not None:
        sent = await callback.message.answer(
            "Step 7/8 - Enter an instance name (e.g., 'jp-arm'), or tap Default:\n"
                "💡 Quick: /empty (default) · /cancel",
            reply_markup=_inline_rows(
                [("✨ Use Default (instance-YYYYMMDD-HHMM)", "hunt:name:default")]
            ),
        )
        await _track_msg(state, sent.message_id)


@router.message(HuntWizardStates.waiting_count)
async def receive_count(message: Message, state: FSMContext) -> None:
    raw = (message.text or "").strip()
    if not raw.isdigit() or not (1 <= int(raw) <= 5):
        await message.answer("Enter an integer between 1 and 5:")
        return
    await _track_msg(state, message.message_id)
    await state.update_data(count=int(raw))
    await state.set_state(HuntWizardStates.waiting_display_name)
    sent = await message.answer(
        "Step 7/8 - Enter an instance name (e.g., 'jp-arm'), or tap Default:\n"
            "💡 Quick: /empty (default) · /cancel",
        reply_markup=_inline_rows(
            [("✨ Use Default (instance-YYYYMMDD-HHMM)", "hunt:name:default")]
        ),
    )
    await _track_msg(state, sent.message_id)


@router.callback_query(HuntWizardStates.waiting_display_name, F.data == "hunt:name:default")
async def use_default_display_name(
    callback: CallbackQuery, state: FSMContext
) -> None:
    default_name = f"instance-{datetime.now(ZoneInfo('Asia/Ho_Chi_Minh')).strftime('%Y%m%d-%H%M')}"
    await state.update_data(display_name_prefix=default_name)
    await callback.answer(f"Using default name '{default_name}'.")
    await _prompt_cloud_init(callback.message, state)


@router.message(HuntWizardStates.waiting_display_name)
async def receive_display_name(
    message: Message, state: FSMContext
) -> None:
    if message.from_user is None:
        return
    raw_name = (message.text or "").strip()
    if raw_name == "/empty":
        raw_name = f"instance-{datetime.now(ZoneInfo('Asia/Ho_Chi_Minh')).strftime('%Y%m%d-%H%M')}"
    name = raw_name
    if not name or len(name) > 40:
        await message.answer("Name prefix must be 1–40 characters. Try again:")
        return
    await _track_msg(state, message.message_id)
    await state.update_data(display_name_prefix=name)
    await _prompt_cloud_init(message, state)


@router.callback_query(HuntWizardStates.choosing_cloud_init, F.data.startswith("hunt:ci:"))
async def handle_cloud_init_choice(
    callback: CallbackQuery, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    key = callback.data.split(":", maxsplit=2)[2]
    if key == "custom":
        await state.set_state(HuntWizardStates.waiting_custom_cloud_init)
        await callback.answer()
        if callback.message is not None:
            sent = await callback.message.answer(
                "Paste your bash/cloud-config script (starts with #!/bin/bash or #cloud-config):\n"
                    "💡 Quick: /empty (skip) · /cancel"
            )
            await _track_msg(state, sent.message_id)
        return
    script = CLOUD_INIT_PRESETS[key][1] if key in CLOUD_INIT_PRESETS else None
    await state.update_data(cloud_init_script=script)
    await state.set_state(HuntWizardStates.waiting_ssh_key)
    await callback.answer("Cloud-Init configured." if script else "Skipped Cloud-Init.")
    if callback.message is not None:
        sent = await callback.message.answer(
            "Step 8/8 - Paste or upload your SSH public key (.pub/.txt), "
            "or generate an ephemeral key:",
            reply_markup=await _build_hunt_ssh_keyboard(callback.from_user.id, key_vault),
        )
        await _track_msg(state, sent.message_id)


@router.message(HuntWizardStates.waiting_custom_cloud_init)
async def receive_custom_cloud_init(
    message: Message, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if message.from_user is None:
        return
    script = (message.text or "").strip()
    if script == "/empty":
        await _track_msg(state, message.message_id)
        await state.update_data(cloud_init_script=None)
        await state.set_state(HuntWizardStates.waiting_ssh_key)
        sent = await message.answer(
            "Skipped Cloud-Init.\n"
            "Step 8/8 - Paste or upload your SSH public key (.pub/.txt), "
            "or generate an ephemeral key:",
            reply_markup=await _build_hunt_ssh_keyboard(message.from_user.id, key_vault),
        )
        await _track_msg(state, sent.message_id)
        return
    if not script:
        await message.answer("Please paste a non-empty Cloud-Init script:")
        return
    await _track_msg(state, message.message_id)
    await state.update_data(cloud_init_script=script)
    await state.set_state(HuntWizardStates.waiting_ssh_key)
    sent = await message.answer(
        "Custom Cloud-Init saved.\n"
        "Step 8/8 - Paste or upload your SSH public key (.pub/.txt), "
        "or generate an ephemeral key:",
        reply_markup=await _build_hunt_ssh_keyboard(message.from_user.id, key_vault),
    )
    await _track_msg(state, sent.message_id)




@router.callback_query(HuntWizardStates.waiting_ssh_key, F.data.startswith("hunt:ssh:vault:"))
async def use_vault_ssh_key_and_launch(
    callback: CallbackQuery,
    state: FSMContext,
    sniper_engine: SniperEngine,
    key_vault: SshKeyVaultService,
) -> None:
    """Launch hunt using a stored public key from the user's SSH Key Vault."""
    if callback.from_user is None or callback.data is None:
        return
    key_id = callback.data.split(":", maxsplit=3)[3]
    try:
        rec = await key_vault.get_key(callback.from_user.id, key_id)
    except DomainError as exc:
        await callback.answer(str(exc), show_alert=True)
        return

    data = await state.get_data()
    await state.clear()
    await callback.answer(f"Using vault key '{rec.name}'")

    config = ShapeConfig(
        shape=data.get("shape", AlwaysFreePolicy.FREE_ARM_SHAPE),
        ocpus=float(data.get("ocpus", 2.0)),
        memory_gb=float(data.get("memory_gb", 12.0)),
        boot_volume_gb=int(data.get("boot_volume_gb", 50)),
    )
    try:
        jobs = await sniper_engine.start_multi_hunt(
            callback.from_user.id,
            shape_config=config,
            ssh_public_key=rec.public_key,
            display_name_prefix=data.get("display_name_prefix", "oci-bot"),
            count=data["count"],
            account_id=data["account_id"],
            availability_domain=data.get("availability_domain"),
            image_id=data.get("image_id"),
            subnet_id=data.get("subnet_id"),
            advanced=_build_advanced_from_state(data),
        )
        await _cleanup_wizard_messages(callback.message, data.get("wizard_msg_ids", []))
        if callback.message is not None:
            if len(jobs) == 1:
                entries = await sniper_engine.get_status_report(callback.from_user.id)
                entry = next((e for e in entries if e["id"] == jobs[0].id), None)
                await callback.message.answer(
                    _format_job_panel(jobs[0], entry),
                    reply_markup=build_job_control_keyboard(jobs[0]),
                )
            else:
                await callback.message.answer(
                    f"Started {len(jobs)} concurrent jobs using vault key '{rec.name}':",
                    reply_markup=build_jobs_keyboard(jobs),
                )
    except (DomainError, OciError, ValueError) as exc:
        if callback.message is not None:
            await callback.message.answer(f"Unable to start sniper jobs: {exc}")


async def _finish_generated_key_hunt(
    message: Message | None,
    user_id: int,
    username: str | None,
    key_name: str,
    state: FSMContext,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    data = await state.get_data()
    await state.clear()
    saved_to_vault = False
    try:
        rec = await key_vault.generate_and_store_key(
            user_id, username, name=key_name, key_type="ed25519"
        )
        pub_key = rec.public_key
        saved_to_vault = True
    except (FeatureLockedError, PermissionError):
        priv_pem, pub_key = generate_ephemeral_ed25519_keypair()
        ssh_manager.store_ephemeral_key(user_id, priv_pem)

    config = ShapeConfig(
        shape=data.get("shape", AlwaysFreePolicy.FREE_ARM_SHAPE),
        ocpus=float(data.get("ocpus", 2.0)),
        memory_gb=float(data.get("memory_gb", 12.0)),
        boot_volume_gb=int(data.get("boot_volume_gb", 50)),
    )
    try:
        jobs = await sniper_engine.start_multi_hunt(
            user_id,
            shape_config=config,
            ssh_public_key=pub_key,
            display_name_prefix=data.get("display_name_prefix", "oci-bot"),
            count=data["count"],
            account_id=data["account_id"],
            availability_domain=data.get("availability_domain"),
            image_id=data.get("image_id"),
            subnet_id=data.get("subnet_id"),
            advanced=_build_advanced_from_state(data),
        )
        await _cleanup_wizard_messages(message, data.get("wizard_msg_ids", []))
        if not saved_to_vault and message is not None:
            try:
                await message.answer_document(
                    BufferedInputFile(priv_pem.encode("utf-8"), filename=f"{key_name}.pem"),
                    caption=(
                        "🔑 Save this private key safely "
                        "(needed to SSH into your VM once provisioned)."
                    ),
                )
            except Exception as exc:
                logging.getLogger(__name__).debug("Send ephemeral key skipped: %s", exc)
        note = (
            f"🔑 Saved Ed25519 key '<b>{html.escape(key_name)}</b>' to /vault.\n\n"
            if saved_to_vault
            else "🔑 Ephemeral Ed25519 key sent above as .pem file (save it safely!).\n\n"
        )
        if message is not None:
            if len(jobs) == 1:
                entries = await sniper_engine.get_status_report(user_id)
                entry = next((e for e in entries if e["id"] == jobs[0].id), None)
                await message.answer(
                    note + _format_job_panel(jobs[0], entry),
                    parse_mode="HTML",
                    reply_markup=build_job_control_keyboard(jobs[0]),
                )
            else:
                await message.answer(
                    note + f"Started {len(jobs)} concurrent jobs:",
                    parse_mode="HTML",
                    reply_markup=build_jobs_keyboard(jobs),
                )
    except (DomainError, OciError, ValueError) as exc:
        if not saved_to_vault:
            ssh_manager.pop_ephemeral_key(user_id)
        if message is not None:
            await message.answer(f"Unable to start sniper jobs: {exc}")


@router.callback_query(HuntWizardStates.waiting_ssh_key, F.data.startswith("hunt:kvpage:"))
async def handle_hunt_vault_page(
    callback: CallbackQuery, key_vault: SshKeyVaultService
) -> None:
    if callback.from_user is None or callback.data is None or callback.message is None:
        return
    page_str = callback.data.split(":", maxsplit=2)[2]
    page = int(page_str) if page_str.isdigit() else 0
    await callback.answer()
    await callback.message.edit_reply_markup(
        reply_markup=await _build_hunt_ssh_keyboard(callback.from_user.id, key_vault, page=page)
    )


@router.callback_query(HuntWizardStates.waiting_ssh_key, F.data == "hunt:ssh:gen")
async def ask_generated_key_name(
    callback: CallbackQuery,
    state: FSMContext,
    account_service: AccountService,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    """Prompt for a custom or default name to save the generated SSH key in /vault."""
    if callback.from_user is None:
        return
    ent = await account_service.get_entitlements(callback.from_user.id)
    if not ent.allow_key_vault:
        await callback.answer("Generated ephemeral Ed25519 key!")
        await _finish_generated_key_hunt(
            callback.message,
            callback.from_user.id,
            callback.from_user.username,
            "ephemeral",
            state,
            sniper_engine,
            ssh_manager,
            key_vault,
        )
        return

    await state.set_state(HuntWizardStates.waiting_gen_key_name)
    await callback.answer()
    if callback.message is not None:
        sent = await callback.message.answer(
            "Enter a name to save this new Ed25519 key in /vault, or tap Default:\n"
                "💡 Quick: /empty (default) · /cancel",
            reply_markup=_inline_rows(
                [("✨ Use Default (ssh-YYYYMMDD-HHMM)", "hunt:ssh:gendefault")]
            ),
        )
        await _track_msg(state, sent.message_id)


@router.callback_query(HuntWizardStates.waiting_gen_key_name, F.data == "hunt:ssh:gendefault")
async def generate_default_named_key_and_launch(
    callback: CallbackQuery,
    state: FSMContext,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    if callback.from_user is None:
        return
    default_name = f"ssh-{datetime.now(ZoneInfo('Asia/Ho_Chi_Minh')).strftime('%Y%m%d-%H%M')}"
    await callback.answer(f"Saving key '{default_name}'...")
    await _finish_generated_key_hunt(
        callback.message,
        callback.from_user.id,
        callback.from_user.username,
        default_name,
        state,
        sniper_engine,
        ssh_manager,
        key_vault,
    )


@router.message(HuntWizardStates.waiting_gen_key_name)
async def generate_custom_named_key_and_launch(
    message: Message,
    state: FSMContext,
    sniper_engine: SniperEngine,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    if message.from_user is None:
        return
    key_name = (message.text or "").strip()
    if not key_name or len(key_name) > 32:
        await message.answer("Key name must be 1–32 characters. Try again:")
        return
    await _track_msg(state, message.message_id)
    await _finish_generated_key_hunt(
        message,
        message.from_user.id,
        message.from_user.username,
        key_name,
        state,
        sniper_engine,
        ssh_manager,
        key_vault,
    )


@router.message(HuntWizardStates.waiting_ssh_key)
async def receive_ssh_key(
    message: Message, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    if message.from_user is None:
        return
    ssh_key = (message.text or "").strip()
    if message.document is not None and message.bot is not None:
        file_size = message.document.file_size or 0
        file_name = (message.document.file_name or "").lower()
        if file_size > 16384:
            await message.answer("SSH key file too large (max 16 KB). Upload a .pub/.txt file:")
            return
        if file_name and not file_name.endswith((".pub", ".txt", ".key")):
            await message.answer("Unsupported file type. Upload a .pub or .txt SSH key file:")
            return
        buf = io.BytesIO()
        await message.bot.download(message.document, destination=buf)
        ssh_key = buf.getvalue().decode("utf-8", errors="ignore").strip()
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete SSH key message: %s", exc)
    if not (ssh_key.startswith("ssh-rsa ") or ssh_key.startswith("ssh-ed25519 ")):
        await message.answer(
            "Invalid SSH public key. Must start with 'ssh-rsa ' or 'ssh-ed25519 ':"
        )
        return

    data = await state.get_data()
    await state.clear()

    config = ShapeConfig(
        shape=data.get("shape", AlwaysFreePolicy.FREE_ARM_SHAPE),
        ocpus=float(data.get("ocpus", 2.0)),
        memory_gb=float(data.get("memory_gb", 12.0)),
        boot_volume_gb=int(data.get("boot_volume_gb", 50)),
    )
    try:
        jobs = await sniper_engine.start_multi_hunt(
            message.from_user.id,
            shape_config=config,
            ssh_public_key=ssh_key,
            display_name_prefix=data.get("display_name_prefix", "oci-bot"),
            count=data["count"],
            account_id=data["account_id"],
            availability_domain=data.get("availability_domain"),
            image_id=data.get("image_id"),
            subnet_id=data.get("subnet_id"),
            advanced=_build_advanced_from_state(data),
        )
        await _cleanup_wizard_messages(message, data.get("wizard_msg_ids", []))
        if len(jobs) == 1:
            entries = await sniper_engine.get_status_report(message.from_user.id)
            entry = next((e for e in entries if e["id"] == jobs[0].id), None)
            await message.answer(
                _format_job_panel(jobs[0], entry),
                reply_markup=build_job_control_keyboard(jobs[0]),
            )
        else:
            await message.answer(
                f"Started {len(jobs)} concurrent jobs for {config.shape}:",
                reply_markup=build_jobs_keyboard(jobs),
            )
    except (DomainError, OciError, ValueError) as exc:
        await message.answer(f"Unable to start sniper jobs: {exc}")


@router.message(Command("tasks", "config", "pause", "resume"))
@router.message(F.text == "📋 Tasks")
async def list_tasks(
    message: Message,
    sniper_engine: SniperEngine,
    runtime_state: RuntimeState | None = None,
) -> None:
    """List all sniper jobs as clickable buttons to inspect or control."""
    if message.from_user is None:
        return
    jobs = await sniper_engine.list_jobs(message.from_user.id)
    if not jobs:
        await message.answer("You have no sniper jobs. Use /hunt to start one.")
        return
    await send_single_panel(
        message,
        runtime_state,
        "tasks",
        "Your Sniper Jobs (tap any job to Pause, Resume, Edit, or view Logs):",
        reply_markup=build_jobs_keyboard(jobs),
    )


@router.callback_query(F.data.startswith("job:"))
async def handle_job_callback(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Handle interactive button actions for individual sniper jobs."""
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":")
    action = parts[1]
    job_id = parts[2] if len(parts) > 2 else ""
    user_id = callback.from_user.id

    try:
        if action in ("list", "page"):
            page = int(job_id) if action == "page" and job_id.isdigit() else 0
            jobs = await sniper_engine.list_jobs(user_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"Your Sniper Jobs ({len(jobs)} total — tap any job to control):",
                    reply_markup=build_jobs_keyboard(jobs, page=page),
                )
            return

        if action == "tpl_save":
            job = await sniper_engine.get_job(user_id, job_id)
            tpl = await sniper_engine.save_template_from_job(user_id, job_id, job.display_name)
            await callback.answer(f"💾 Saved template '{tpl.name}'!", show_alert=True)
            return

        if action == "view":
            job = await sniper_engine.get_job(user_id, job_id)
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "pause":
            job = await sniper_engine.pause_job(user_id, job_id)
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer("Job paused.")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "resume":
            job = await sniper_engine.resume_job(user_id, job_id)
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer("Job resumed.")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "log":
            lines = sniper_engine.get_recent_logs(user_id, limit=15, job_id=job_id)
            await callback.answer()
            if callback.message is not None:
                if not lines:
                    await callback.message.answer("No recent logs yet.")
                else:
                    chunks = chunk_log_lines("RECENT LOGS", lines)
                    kb = build_log_keyboard(job_id=job_id, limit=15)
                    for idx, chunk in enumerate(chunks):
                        await callback.message.answer(
                            chunk,
                            parse_mode="HTML",
                            reply_markup=kb if idx == len(chunks) - 1 else None,
                        )
            return

        if action == "intmenu":
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_reply_markup(
                    reply_markup=build_interval_presets_keyboard(job_id)
                )
            return

        if action == "intset":
            min_s, max_s = float(parts[3]), float(parts[4])
            job = await sniper_engine.update_job_config(
                user_id, job_id, min_retry_seconds=min_s, max_retry_seconds=max_s
            )
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer(f"Retry interval set to {int(min_s)}-{int(max_s)}s.")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "repmenu":
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_reply_markup(
                    reply_markup=build_report_presets_keyboard(job_id)
                )
            return

        if action == "repset":
            rep_s = float(parts[3])
            job = await sniper_engine.update_job_config(
                user_id, job_id, report_interval_seconds=rep_s
            )
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer("Report frequency updated.")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "ad":
            job = await sniper_engine.get_job(user_id, job_id)
            ads = await sniper_engine.discover_availability_domains(user_id, job.account_id)
            await state.update_data(edit_job_id=job_id, edit_ads=ads)
            buttons = [(f"📍 {ad}", f"job:adset:{job_id}:{idx}") for idx, ad in enumerate(ads)] + [
                ("⬅️ Back", f"job:view:{job_id}")
            ]
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_reply_markup(reply_markup=_inline_rows(buttons))
            return

        if action == "adset":
            idx = int(parts[3])
            data = await state.get_data()
            ads = data.get("edit_ads", [])
            if idx >= len(ads):
                await callback.answer("AD list expired. Tap Switch AD again.", show_alert=True)
                return
            job = await sniper_engine.update_job_config(
                user_id, job_id, availability_domain=ads[idx]
            )
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer(f"Switched AD to {ads[idx]}.")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "name":
            await state.set_state(EditJobStates.waiting_new_name)
            await state.update_data(edit_job_id=job_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer("Enter new instance display name (or /cancel):")
            return

        if action == "shape":
            await state.set_state(EditJobStates.waiting_new_shape)
            await state.update_data(edit_job_id=job_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter new 'OCPU RAM_GB' (e.g., '2 12' or '1 6', or /cancel):"
                )
            return

        if action == "intcustom":
            await state.set_state(EditJobStates.waiting_custom_interval)
            await state.update_data(edit_job_id=job_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter custom retry interval 'MIN MAX' in seconds "
                    "(e.g., '25 55', min >= 10s, or /cancel):"
                )
            return

        if action == "repcustom":
            await state.set_state(EditJobStates.waiting_custom_report)
            await state.update_data(edit_job_id=job_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter custom report frequency in minutes (e.g., '15', or '0' to turn off):\n"
                        "💡 Quick: /cancel"
                )
            return

        if action == "cancel":
            await sniper_engine.cancel_job(user_id, job_id)
            job = await sniper_engine.get_job(user_id, job_id)
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer("Job cancelled. You can Restart or Delete it below.")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "restart":
            job = await sniper_engine.restart_job(user_id, job_id)
            entries = await sniper_engine.get_status_report(user_id)
            entry = next((e for e in entries if e["id"] == job.id), None)
            await callback.answer("Job restarted!")
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_job_panel(job, entry),
                    reply_markup=build_job_control_keyboard(job),
                )
            return

        if action == "delete":
            job = await sniper_engine.get_job(user_id, job_id)
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete Job",
                                callback_data=f"job:do_delete:{job_id}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel",
                                callback_data=f"job:view:{job_id}",
                            ),
                        ]
                    ]
                )
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Delete Sniper Job</b>\n\n"
                    f"Delete job <code>{html.escape(job.display_name)}</code>?",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return

        if action == "do_delete":
            await sniper_engine.delete_job(user_id, job_id)
            jobs = await sniper_engine.list_jobs(user_id)
            await callback.answer("Job deleted.")
            if callback.message is not None:
                if jobs:
                    await callback.message.edit_text(
                        "Your Sniper Jobs (tap any job to Pause, Resume, Edit, or view Logs):",
                        reply_markup=build_jobs_keyboard(jobs),
                    )
                else:
                    await callback.message.edit_text(
                        "All sniper jobs deleted. Use /hunt to create a new job."
                    )
            return
    except (DomainError, OciError, ValueError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.message(EditJobStates.waiting_new_name)
async def apply_new_job_name(
    message: Message, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    if message.from_user is None:
        return
    data = await state.get_data()
    await state.clear()
    try:
        job = await sniper_engine.update_job_config(
            message.from_user.id,
            data["edit_job_id"],
            display_name=(message.text or "").strip(),
        )
        await message.answer(
            f"Updated instance name to '{job.display_name}'.",
            reply_markup=build_job_control_keyboard(job),
        )
    except (DomainError, ValueError) as exc:
        await message.answer(f"Failed to update name: {exc}")


@router.message(EditJobStates.waiting_new_shape)
async def apply_new_job_shape(
    message: Message, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    if message.from_user is None:
        return
    parts = (message.text or "").strip().split()
    if len(parts) != 2:
        await message.answer("Enter 2 numbers: OCPU RAM_GB (e.g., 2 12):")
        return
    try:
        ocpus, mem = float(parts[0]), float(parts[1])
    except ValueError:
        await message.answer("Invalid numbers. Example: 2 12")
        return

    data = await state.get_data()
    await state.clear()
    try:
        job = await sniper_engine.update_job_config(
            message.from_user.id, data["edit_job_id"], ocpus=ocpus, memory_gb=mem
        )
        await message.answer(
            f"Updated specs to {job.ocpus} OCPU / {job.memory_gb} GB RAM.",
            reply_markup=build_job_control_keyboard(job),
        )
    except (DomainError, ValueError) as exc:
        await message.answer(f"Failed to update OCPU/RAM: {exc}")


@router.message(EditJobStates.waiting_custom_interval)
async def apply_custom_interval(
    message: Message, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    if message.from_user is None:
        return
    parts = (message.text or "").strip().split()
    if len(parts) != 2:
        await message.answer("Enter 2 numbers: MIN MAX seconds (e.g., 25 55):")
        return
    try:
        min_s, max_s = float(parts[0]), float(parts[1])
    except ValueError:
        await message.answer("Invalid numbers. Example: 25 55")
        return

    data = await state.get_data()
    await state.clear()
    try:
        job = await sniper_engine.update_job_config(
            message.from_user.id,
            data["edit_job_id"],
            min_retry_seconds=min_s,
            max_retry_seconds=max_s,
        )
        await message.answer(
            f"Updated retry interval to {int(min_s)}–{int(max_s)}s (jitter).",
            reply_markup=build_job_control_keyboard(job),
        )
    except (DomainError, ValueError) as exc:
        await message.answer(f"Failed to update interval: {exc}")


@router.message(EditJobStates.waiting_custom_report)
async def apply_custom_report(
    message: Message, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    if message.from_user is None:
        return
    raw = (message.text or "").strip()
    try:
        minutes = float(raw)
    except ValueError:
        await message.answer("Enter a valid number of minutes (e.g., 15, or 0 for Off):")
        return

    data = await state.get_data()
    await state.clear()
    try:
        job = await sniper_engine.update_job_config(
            message.from_user.id,
            data["edit_job_id"],
            report_interval_seconds=minutes * 60.0,
        )
        label = "Off" if minutes == 0 else f"every {int(minutes)}m"
        await message.answer(
            f"Updated periodic report frequency to {label}.",
            reply_markup=build_job_control_keyboard(job),
        )
    except (DomainError, ValueError) as exc:
        await message.answer(f"Failed to update report frequency: {exc}")


@router.callback_query(F.data.startswith("log:"))
async def handle_log_callback(
    callback: CallbackQuery, state: FSMContext, sniper_engine: SniperEngine
) -> None:
    """Refresh job log lines, load +15 more lines, or delete the log message."""
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":")
    action = parts[1]
    if action == "delete":
        await callback.answer("Deleted.")
        if callback.message is not None:
            await callback.message.delete()
        return

    limit = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 15
    target_job_id = parts[3] if len(parts) > 3 and parts[3] else None

    if action == "custom":
        await state.set_state(EditJobStates.waiting_log_lines)
        await state.update_data(log_job_id=target_job_id or "")
        await callback.answer()
        if callback.message is not None:
            await callback.message.answer(
                "Enter number of recent log lines to display (1–500, or /cancel):"
            )
        return

    if action in ("refresh", "more"):
        lines = sniper_engine.get_recent_logs(
            callback.from_user.id, limit=limit, job_id=target_job_id
        )
        await callback.answer(f"Showing up to {limit} lines.")
        if callback.message is not None:
            if not lines:
                await callback.message.edit_text("No recent sniper logs yet.")
                return
            chunks = chunk_log_lines("RECENT LOGS", lines)
            kb = build_log_keyboard(job_id=target_job_id or "", limit=limit)
            try:
                await callback.message.edit_text(
                    chunks[0],
                    parse_mode="HTML",
                    reply_markup=kb if len(chunks) == 1 else None,
                )
            except Exception as exc:
                if "message is not modified" not in str(exc).lower():
                    logging.getLogger(__name__).debug("Log edit skipped: %s", exc)
            for idx, chunk in enumerate(chunks[1:], 1):
                await callback.message.answer(
                    chunk,
                    parse_mode="HTML",
                    reply_markup=kb if idx == len(chunks) - 1 else None,
                )


@router.message(EditJobStates.waiting_log_lines)
async def apply_custom_log_lines(
    message: Message,
    state: FSMContext,
    sniper_engine: SniperEngine,
) -> None:
    """Display user-specified number of recent sniper log lines."""
    if message.from_user is None:
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit() or not (1 <= int(raw) <= 500):
        await message.answer("Enter a whole number between 1 and 500 (or /cancel):")
        return
    limit = int(raw)
    data = await state.get_data()
    job_id = str(data.get("log_job_id") or "")
    await state.clear()
    lines = sniper_engine.get_recent_logs(
        message.from_user.id, limit=limit, job_id=job_id or None
    )
    if not lines:
        await message.answer("No recent sniper logs yet.")
        return
    chunks = chunk_log_lines("RECENT LOGS", lines)
    kb = build_log_keyboard(job_id=job_id, limit=limit)
    for idx, chunk in enumerate(chunks):
        await message.answer(
            chunk,
            parse_mode="HTML",
            reply_markup=kb if idx == len(chunks) - 1 else None,
        )


