"""Interactive OCI compute instance selector, control panel, VNICs, and SSH terminal."""

from __future__ import annotations

import asyncio
import html
import io
import logging
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

from oci_bot.application.services import (
    AccountService,
    ComputeService,
    SshKeyVaultService,
    VmScheduleService,
)
from oci_bot.domain.models import (
    DomainError,
    FeatureLockedError,
    InstanceAction,
    InstanceDetails,
    InstancePerformanceMetrics,
    format_instance_uptime,
)
from oci_bot.infrastructure.oci.client import OciError
from oci_bot.infrastructure.ssh.session_manager import SshSessionManager
from oci_bot.presentation.keyboards.inline import (
    build_instance_control_keyboard,
    build_instance_performance_keyboard,
    build_instances_keyboard,
    build_ssh_session_keyboard,
    build_terminate_confirm_keyboard,
    build_vnics_keyboard,
)
from oci_bot.presentation.middlewares.rate_limit import RuntimeState, send_single_panel

router = Router(name="instances")


class InstanceActionStates(StatesGroup):
    """FSM states for renaming, serial console, and direct SSH terminal sessions."""

    waiting_new_name = State()
    waiting_console_ssh_key = State()
    waiting_ssh_user = State()
    waiting_ssh_port = State()
    waiting_ssh_auth = State()
    waiting_ssh_private_key = State()
    waiting_ssh_password = State()
    waiting_vault_unlock_for_ssh = State()
    ssh_connected = State()
    waiting_sec_rule = State()
    waiting_schedule_time = State()
    waiting_vol_size = State()
    waiting_vol_name = State()



async def _track_wiz(state: FSMContext, *msg_ids: int | None) -> None:
    data = await state.get_data()
    tracked = list(data.get("wizard_msg_ids", []))
    for mid in msg_ids:
        if mid is not None and mid not in tracked:
            tracked.append(mid)
    await state.update_data(wizard_msg_ids=tracked)


async def _clean_wiz(message: Message | None, msg_ids: list[int]) -> None:
    if message is None or message.bot is None:
        return
    for mid in msg_ids:
        try:
            await message.bot.delete_message(chat_id=message.chat.id, message_id=mid)
        except Exception as exc:
            logging.getLogger(__name__).debug("Could not delete msg %s: %s", mid, exc)


_PERF_WINDOWS = {
    "1h": 60,
    "6h": 360,
    "24h": 1440,
    "7d": 10080,
}



def _fmt_created_tz(raw: str, tz_name: str = "Asia/Ho_Chi_Minh") -> str:
    txt = (raw or "").strip()
    if not txt:
        return "N/A"
    try:
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        try:
            tz = ZoneInfo(tz_name)
        except Exception:
            tz = ZoneInfo("Asia/Ho_Chi_Minh")
        return dt.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return txt


def _format_instance_panel(
    details: InstanceDetails, tz_name: str = "Asia/Ho_Chi_Minh"
) -> str:
    vnic_lines = "\n".join(
        f"  - {html.escape(v.display_name)}: Public={html.escape(v.public_ip or 'N/A')}, "
        f"Private={html.escape(v.private_ip or 'N/A')}"
        for v in details.vnics
    )
    primary_ip = next((v.public_ip for v in details.vnics if v.public_ip), None)
    default_user = (details.default_ssh_user or "opc").strip() or "opc"
    ssh_hint = (
        f"\n• Quick SSH: <code>ssh {html.escape(default_user)}@{html.escape(primary_ip)}</code>"
        if primary_ip
        else ""
    )
    uptime_str = format_instance_uptime(
        details.time_created,
        details.lifecycle_state,
        last_started_at=details.last_started_at,
        uptime_source=details.uptime_source,
    )
    os_line = f"• OS: {html.escape(details.os_name)}\n" if details.os_name else ""
    return (
        f"<b>Instance Control Panel: {html.escape(details.display_name)}</b>\n"
        f"• State: {html.escape(details.lifecycle_state)}\n"
        f"• Uptime: {html.escape(uptime_str)}\n"
        f"{os_line}"
        f"• Default User: <code>{html.escape(default_user)}</code>\n"
        f"• Shape: {html.escape(details.shape)} "
        f"({details.ocpus or '-'} OCPU / {details.memory_gb or '-'} GB)\n"
        f"• AD / FD: {html.escape(details.availability_domain)} / "
        f"{html.escape(details.fault_domain or 'N/A')}\n"
        f"• Created: {html.escape(_fmt_created_tz(details.time_created, tz_name))}\n"
        f"• VNICs:\n{vnic_lines or '  None'}"
        f"{ssh_hint}"
    )


def _format_performance_panel(
    details: InstanceDetails, perf: InstancePerformanceMetrics
) -> str:
    uptime_str = format_instance_uptime(
        details.time_created,
        details.lifecycle_state,
        last_started_at=details.last_started_at,
        uptime_source=details.uptime_source,
    )

    def _pct(cur: float | None, avg: float | None, mx: float | None) -> str:
        if cur is None:
            return "N/A"
        return f"{cur:.1f}% (avg {avg:.1f}% / max {mx:.1f}%)"

    def _rate(val: float | None) -> str:
        if val is None:
            return "N/A"
        if val >= 1024.0:
            return f"{val / 1024.0:.2f} MB/s"
        return f"{val:.1f} KB/s"

    load_str = f"{perf.load_avg:.2f}" if perf.load_avg is not None else "N/A"
    lines = [
        f"<b>📊 Performance: {html.escape(details.display_name)}</b>",
        f"• State: {html.escape(details.lifecycle_state)} · Uptime: {html.escape(uptime_str)}",
        f"• Window: <b>{html.escape(perf.window_label)}</b> ({perf.sample_count} samples)",
        f"• CPU: {_pct(perf.cpu_current, perf.cpu_avg, perf.cpu_max)}",
        f"• RAM: {_pct(perf.memory_current, perf.memory_avg, perf.memory_max)}",
        f"• Load Avg (1m): {load_str}",
        f"• Network I/O: ↓ {_rate(perf.net_in_kbps)} | ↑ {_rate(perf.net_out_kbps)}",
        f"• Disk I/O: R {_rate(perf.disk_read_kbps)} | W {_rate(perf.disk_write_kbps)}",
    ]
    if perf.note:
        lines.append(f"\n<i>{html.escape(perf.note)}</i>")
    return "\n".join(lines)


@router.message(Command("instances"))
@router.message(F.text == "🖥 Instances")
async def list_instances(
    message: Message,
    compute_service: ComputeService,
    runtime_state: RuntimeState | None = None,
) -> None:
    """List compute instances as clickable buttons; tap an instance to control it."""
    if message.from_user is None:
        return
    wait_msg = await send_single_panel(
        message,
        runtime_state,
        "instances",
        "⏳ Fetching your compute instances, please wait...",
    )
    try:
        instances = await compute_service.list_instances(message.from_user.id)
        if not instances:
            await wait_msg.edit_text("No active compute instances found in this tenancy.")
            return
        await wait_msg.edit_text(
            "Your Compute Instances (tap any instance to view details & actions):",
            reply_markup=build_instances_keyboard(instances),
        )
    except (DomainError, OciError) as exc:
        await wait_msg.edit_text(f"Unable to fetch instances: {exc}")


@router.callback_query(F.data.startswith("inst:"))
async def handle_instance_action(
    callback: CallbackQuery,
    state: FSMContext,
    compute_service: ComputeService,
    account_service: AccountService,
    key_vault: SshKeyVaultService,
    vm_schedule_service: VmScheduleService | None = None,
    dynamic_config: object | None = None,
) -> None:
    """Handle instance list, single-instance panel, VNICs, rename, console, SSH, and power."""
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":", maxsplit=2)
    if len(parts) != 3:
        await callback.answer("Invalid instance action.", show_alert=True)
        return

    action_str, short_id = parts[1], parts[2]
    user_id = callback.from_user.id
    if (
        action_str in ("LIST", "PAGE", "VIEW", "DETAILS", "PERF", "VNICS", "SECLIST", "VOLS")
        and callback.message is not None
    ):
        await callback.answer("⏳ Loading...")
        try:
            await callback.message.edit_text("⏳ Fetching information from OCI, please wait...")
        except Exception as exc:
            logging.getLogger(__name__).debug("Loading notice skipped: %s", exc)
    try:
        instances = await compute_service.list_instances(user_id)
        if action_str in ("LIST", "PAGE"):
            page = int(short_id) if action_str == "PAGE" and short_id.isdigit() else 0
            await callback.answer()
            if callback.message is not None:
                if instances:
                    await callback.message.edit_text(
                        f"Your Compute Instances ({len(instances)} total — tap any to control):",
                        reply_markup=build_instances_keyboard(instances, page=page),
                    )
                else:
                    await callback.message.edit_text("No active compute instances found.")
            return

        target = next((i for i in instances if i.instance_id.endswith(short_id)), None)
        if target is None:
            await callback.answer("Instance no longer exists.", show_alert=True)
            return

        tz_name = (
            dynamic_config.get("log_timezone", "Asia/Ho_Chi_Minh")
            if dynamic_config is not None and hasattr(dynamic_config, "get")
            else "Asia/Ho_Chi_Minh"
        )
        if action_str in ("VIEW", "DETAILS"):
            details = await compute_service.get_instance_details(user_id, target.instance_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_instance_panel(details, tz_name=tz_name),
                    parse_mode="HTML",
                    reply_markup=build_instance_control_keyboard(short_id),
                )
            return

        if action_str == "PERF":
            details = await compute_service.get_instance_details(user_id, target.instance_id)
            perf = await compute_service.get_instance_performance(
                user_id,
                target.instance_id,
                details.compartment_id,
                window_minutes=60,
                window_label="1h",
            )
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_performance_panel(details, perf),
                    parse_mode="HTML",
                    reply_markup=build_instance_performance_keyboard(short_id, "1h"),
                )
            return

        if action_str == "SECLIST":
            sl = await compute_service.get_instance_security_list(user_id, target.instance_id)
            await callback.answer()
            if callback.message is not None:
                text, kb = _format_seclist_panel(sl, short_id)
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            return

        if action_str == "VOLS":
            vols, total_gb = await compute_service.list_instance_volumes(
                user_id, target.instance_id
            )
            await callback.answer()
            if callback.message is not None:
                text, kb = _format_volumes_panel(target.display_name, vols, total_gb, short_id)
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            return

        if action_str == "SCHED":
            if vm_schedule_service is None:
                await callback.answer("Scheduler unavailable.", show_alert=True)
                return
            await callback.answer()
            scheds = await vm_schedule_service.list_schedules(
                user_id, instance_id=target.instance_id
            )
            if callback.message is not None:
                text, kb = _format_sched_panel(target.display_name, scheds, short_id)
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            return

        if action_str == "VNICS":
            vnics = await compute_service.list_vnics(user_id, target.instance_id)
            await callback.answer()
            if callback.message is not None:
                vnic_text = "\n".join(
                    f"- {v.display_name} ({'Primary' if v.is_primary else 'Secondary'}): "
                    f"Public={v.public_ip or 'N/A'}, Private={v.private_ip}"
                    for v in vnics
                )
                await callback.message.edit_text(
                    f"VNICs for {target.display_name}:\n\n{vnic_text or 'No VNICs'}",
                    reply_markup=build_vnics_keyboard(short_id, vnics),
                )
            return

        if action_str == "RENAME":
            await state.set_state(InstanceActionStates.waiting_new_name)
            await state.update_data(target_instance_id=target.instance_id, short_id=short_id)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    f"Enter new display name for '{target.display_name}' (or /cancel):"
                )
            return

        if action_str == "CONSOLE":
            await state.set_state(InstanceActionStates.waiting_console_ssh_key)
            await state.update_data(target_instance_id=target.instance_id, short_id=short_id)
            await callback.answer()
            if callback.message is not None:
                try:
                    v_keys = await key_vault.list_keys(user_id)
                except FeatureLockedError:
                    v_keys = []
                kb = (
                    InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text=f"🔑 Vault: {k.name}",
                                    callback_data=f"instcon:vault:{k.id}",
                                )
                            ]
                            for k in v_keys[:6]
                        ]
                    )
                    if v_keys
                    else None
                )
                await callback.message.answer(
                    "Pick a Vault key, or paste/upload (.pub/.txt) SSH public key for "
                    f"Serial Console '{target.display_name}' (or /cancel):",
                    reply_markup=kb,
                )
            return

        if action_str == "SSH":
            ent = await account_service.get_entitlements(user_id)
            if not ent.allow_ssh_terminal:
                await callback.answer(
                    "SSH Terminal requires PRO or VIP tier. Use /upgrade.", show_alert=True
                )
                return
            if not target.public_ip:
                await callback.answer("This instance has no Public IP.", show_alert=True)
                return
            default_user = "opc"
            try:
                details = await compute_service.get_instance_details(user_id, target.instance_id)
                default_user = (details.default_ssh_user or "opc").strip() or "opc"
            except Exception as exc:
                logging.getLogger(__name__).debug("Default SSH user lookup fallback: %s", exc)
            await state.set_state(InstanceActionStates.waiting_ssh_user)
            await state.update_data(
                ssh_host=target.public_ip,
                short_id=short_id,
                default_ssh_user=default_user,
            )
            await callback.answer()
            if callback.message is not None:
                presets: list[InlineKeyboardButton] = []
                if default_user not in ("ubuntu", "opc", "root"):
                    presets.append(
                        InlineKeyboardButton(
                            text=f"⭐ {default_user} (Default)",
                            callback_data=f"ssh:user:{default_user}",
                        )
                    )
                presets.extend(
                    [
                        InlineKeyboardButton(
                            text="🐧 ubuntu (Default)" if default_user == "ubuntu" else "🐧 ubuntu",
                            callback_data="ssh:user:ubuntu",
                        ),
                        InlineKeyboardButton(
                            text="☁️ opc (Default)" if default_user == "opc" else "☁️ opc",
                            callback_data="ssh:user:opc",
                        ),
                        InlineKeyboardButton(
                            text="🔑 root",
                            callback_data="ssh:user:root",
                        ),
                    ]
                )
                kb = InlineKeyboardMarkup(inline_keyboard=[presets])
                sent = await callback.message.answer(
                    f"Connecting to <code>{html.escape(target.public_ip)}</code> "
                    f"(Default user: <code>{html.escape(default_user)}</code>).\n"
                    "Tap a preset or type any custom SSH username (or /cancel):",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
                await _track_wiz(state, sent.message_id)
            return

        if action_str == "TERM_ASK":
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"Confirm termination for {target.display_name}:",
                    reply_markup=build_terminate_confirm_keyboard(short_id),
                )
            return

        if action_str in ("TERM_DEL", "TERM_KEEP"):
            preserve = action_str == "TERM_KEEP"
            await compute_service.execute_action(
                user_id,
                target.instance_id,
                InstanceAction.TERMINATE,
                preserve_boot_volume=preserve,
            )
            await callback.answer(
                f"Terminating {target.display_name} "
                f"({'preserving' if preserve else 'deleting'} boot volume)."
            )
            return

        if action_str.startswith("DO_"):
            real_action = InstanceAction(action_str[3:])
            await compute_service.execute_action(user_id, target.instance_id, real_action)
            await callback.answer(f"Sent {real_action.value} to {target.display_name}.")
            details = await compute_service.get_instance_details(user_id, target.instance_id)
            if callback.message is not None:
                await callback.message.edit_text(
                    _format_instance_panel(details, tz_name=tz_name),
                    parse_mode="HTML",
                    reply_markup=build_instance_control_keyboard(short_id),
                )
            return

        action = InstanceAction(action_str)
        if action in (InstanceAction.STOP, InstanceAction.SOFTSTOP, InstanceAction.RESET):
            await callback.answer()
            kb = InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text=f"✅ Confirm {action.value}",
                            callback_data=f"inst:DO_{action.value}:{short_id}",
                        ),
                        InlineKeyboardButton(
                            text="❌ Cancel",
                            callback_data=f"inst:VIEW:{short_id}",
                        ),
                    ]
                ]
            )
            if callback.message is not None:
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm {action.value}</b>\n\n"
                    f"Are you sure you want to send <b>{action.value}</b> to "
                    f"<code>{html.escape(target.display_name)}</code>?",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return

        await compute_service.execute_action(user_id, target.instance_id, action)
        await callback.answer(f"Sent {action.value} to {target.display_name}.")
    except (ValueError, DomainError, OciError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.callback_query(InstanceActionStates.waiting_ssh_user, F.data.startswith("ssh:user:"))
async def pick_ssh_user_button(
    callback: CallbackQuery, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    username = callback.data.split(":", maxsplit=2)[2]
    await state.update_data(ssh_user=username)
    await state.set_state(InstanceActionStates.waiting_ssh_port)
    await callback.answer(f"Username: {username}")
    await _prompt_ssh_port(callback.message, state, callback.from_user.id, ssh_manager)


@router.message(InstanceActionStates.waiting_ssh_user)
async def pick_ssh_user_text(
    message: Message, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if message.from_user is None:
        return
    await _track_wiz(state, message.message_id)
    data = await state.get_data()
    username = (message.text or "").strip() or str(data.get("default_ssh_user") or "opc")
    await state.update_data(ssh_user=username)
    await state.set_state(InstanceActionStates.waiting_ssh_port)
    await _prompt_ssh_port(message, state, message.from_user.id, ssh_manager)


async def _prompt_ssh_port(
    message: Message | None,
    state: FSMContext,
    user_id: int,
    ssh_manager: SshSessionManager,
) -> None:
    if message is None:
        return
    data = await state.get_data()
    remembered = ssh_manager.get_remembered_host_port(user_id, data.get("ssh_host", ""))
    rows = []
    if remembered is not None and remembered not in (22, 2222):
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"⚡ Port {remembered} (Recent)",
                    callback_data=f"ssh:port:{remembered}",
                )
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(text="🔌 Port 22 (Default)", callback_data="ssh:port:22"),
            InlineKeyboardButton(text="🔌 Port 2222", callback_data="ssh:port:2222"),
        ]
    )
    kb = InlineKeyboardMarkup(inline_keyboard=rows)
    sent = await message.answer(
        "Select SSH port or type a custom port number (1–65535):",
        reply_markup=kb,
    )
    await _track_wiz(state, sent.message_id)


@router.callback_query(InstanceActionStates.waiting_ssh_port, F.data.startswith("ssh:port:"))
async def pick_ssh_port_button(
    callback: CallbackQuery,
    state: FSMContext,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    port = int(callback.data.split(":", maxsplit=2)[2])
    await state.update_data(ssh_port=port)
    await state.set_state(InstanceActionStates.waiting_ssh_auth)
    await callback.answer(f"Port: {port}")
    await _prompt_ssh_auth(callback.message, callback.from_user.id, state, ssh_manager, key_vault)


@router.message(InstanceActionStates.waiting_ssh_port)
async def pick_ssh_port_text(
    message: Message,
    state: FSMContext,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    if message.from_user is None:
        return
    raw = (message.text or "").strip()
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).debug("Could not delete SSH port msg: %s", exc)
    if not raw.isdigit() or not (1 <= int(raw) <= 65535):
        await message.answer("Invalid port. Enter a number between 1 and 65535:")
        return
    port = int(raw)
    data = await state.get_data()
    ssh_manager.remember_host_port(message.from_user.id, data.get("ssh_host", ""), port)
    await state.update_data(ssh_port=port)
    await state.set_state(InstanceActionStates.waiting_ssh_auth)
    await _prompt_ssh_auth(message, message.from_user.id, state, ssh_manager, key_vault)


async def _prompt_ssh_auth(
    message: Message | None,
    user_id: int,
    state: FSMContext,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    if message is None:
        return
    rows = [
        [
            InlineKeyboardButton(text="🔑 SSH Private Key", callback_data="ssh:auth:key"),
            InlineKeyboardButton(text="🔐 Password", callback_data="ssh:auth:pass"),
        ]
    ]
    try:
        v_list = await key_vault.list_keys(user_id)
    except FeatureLockedError:
        v_list = []
    for k in v_list[:6]:
        if k.has_private_key:
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"🔑 Vault: {k.name} [{k.key_type}]",
                        callback_data=f"ssh:vault:{k.id}",
                    )
                ]
            )
    if ssh_manager.get_ephemeral_key(user_id) is not None:
        rows.append(
            [InlineKeyboardButton(text="🗝️ Use Ephemeral Key", callback_data="ssh:use_ephemeral")]
        )
    sent = await message.answer(
        "Choose SSH authentication method (credentials stay in RAM only and auto-wipe on /exit):",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await _track_wiz(state, sent.message_id)


@router.callback_query(InstanceActionStates.waiting_ssh_auth, F.data == "ssh:auth:key")
async def choose_ssh_key_auth(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(InstanceActionStates.waiting_ssh_private_key)
    await callback.answer()
    if callback.message is not None:
        sent = await callback.message.answer(
            "Paste or upload your SSH Private Key (.pem/.key) now.\n"
            "Your message will be deleted immediately after loading into RAM.\n💡 Quick: /cancel"
        )
        await _track_wiz(state, sent.message_id)


@router.callback_query(InstanceActionStates.waiting_ssh_auth, F.data == "ssh:auth:pass")
async def choose_ssh_password_auth(callback: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(InstanceActionStates.waiting_ssh_password)
    await callback.answer()
    if callback.message is not None:
        sent = await callback.message.answer(
            "Enter your SSH password now.\n"
            "Your message will be deleted immediately and wiped from RAM on /exit.\n"
                "💡 Quick: /cancel"
        )
        await _track_wiz(state, sent.message_id)


@router.callback_query(
    InstanceActionStates.waiting_ssh_auth, F.data == "ssh:use_ephemeral"
)
async def connect_with_ephemeral_key(
    callback: CallbackQuery, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if callback.from_user is None:
        return
    priv_pem = ssh_manager.pop_ephemeral_key(callback.from_user.id)
    if not priv_pem:
        await callback.answer("No ephemeral key cached. Upload or paste a key.", show_alert=True)
        return
    data = await state.get_data()
    port = int(data.get("ssh_port", 22))
    ssh_manager.open_session(
        callback.from_user.id,
        host=data["ssh_host"],
        username=data["ssh_user"],
        private_key_pem=priv_pem,
        port=port,
    )
    await _clean_wiz(callback.message, data.get("wizard_msg_ids", []))
    await state.set_state(InstanceActionStates.ssh_connected)
    await callback.answer("Connected!")
    if callback.message is not None:
        await callback.message.answer(
            f"🔐 SSH Terminal ready: <code>{html.escape(data['ssh_user'])}@"
            f"{html.escape(data['ssh_host'])}:{port}</code>\n"
            "Send any shell command to run, or tap Close / send /exit to wipe key.",
            parse_mode="HTML",
            reply_markup=build_ssh_session_keyboard(),
        )


@router.message(InstanceActionStates.waiting_ssh_private_key)
async def connect_with_uploaded_key(
    message: Message, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if message.from_user is None:
        return
    priv_pem = (message.text or "").strip()
    if message.document is not None and message.bot is not None:
        if (message.document.file_size or 0) > 32768:
            await message.answer("Private key file too large (max 32 KB).")
            return
        buf = io.BytesIO()
        await message.bot.download(message.document, destination=buf)
        priv_pem = buf.getvalue().decode("utf-8", errors="ignore").strip()

    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete SSH private key message: %s", exc)

    if "PRIVATE KEY-----" not in priv_pem:
        await message.answer("Invalid PEM private key. Paste or upload a valid private key:")
        return

    data = await state.get_data()
    port = int(data.get("ssh_port", 22))
    ssh_manager.open_session(
        message.from_user.id,
        host=data["ssh_host"],
        username=data["ssh_user"],
        private_key_pem=priv_pem,
        port=port,
    )
    await _clean_wiz(message, data.get("wizard_msg_ids", []))
    await state.set_state(InstanceActionStates.ssh_connected)
    await message.answer(
        f"🔐 SSH Terminal ready: <code>{html.escape(data['ssh_user'])}@"
        f"{html.escape(data['ssh_host'])}:{port}</code>\n"
        "Send any shell command to run, or tap Close / send /exit to wipe key.",
        parse_mode="HTML",
        reply_markup=build_ssh_session_keyboard(),
    )




@router.message(InstanceActionStates.waiting_ssh_password)
async def connect_with_password(
    message: Message, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if message.from_user is None:
        return
    password = message.text or ""
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete SSH password message: %s", exc)

    if not password:
        await message.answer("Password cannot be empty. Enter your SSH password:")
        return

    data = await state.get_data()
    port = int(data.get("ssh_port", 22))
    ssh_manager.open_session(
        message.from_user.id,
        host=data["ssh_host"],
        username=data["ssh_user"],
        port=port,
        password=password,
    )
    await _clean_wiz(message, data.get("wizard_msg_ids", []))
    await state.set_state(InstanceActionStates.ssh_connected)
    await message.answer(
        f"🔐 SSH Terminal ready: <code>{html.escape(data['ssh_user'])}@"
        f"{html.escape(data['ssh_host'])}:{port}</code> (Password auth)\n"
        "Send any shell command to run, or tap Close / send /exit to wipe credentials.",
        parse_mode="HTML",
        reply_markup=build_ssh_session_keyboard(),
    )


@router.callback_query(InstanceActionStates.waiting_ssh_auth, F.data.startswith("ssh:vault:"))
async def connect_with_vault_key(
    callback: CallbackQuery,
    state: FSMContext,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    key_id = callback.data.split(":", maxsplit=2)[2]
    try:
        priv_pem = await key_vault.get_decrypted_private_key(callback.from_user.id, key_id)
    except PermissionError:
        await state.update_data(pending_vault_key_id=key_id)
        await state.set_state(InstanceActionStates.waiting_vault_unlock_for_ssh)
        await callback.answer("Vault is locked. Enter passphrase below.")
        if callback.message is not None:
            sent = await callback.message.answer(
                "🔒 Vault is locked. Enter your Vault Passphrase to unlock & connect "
                "(message will be deleted immediately):\n💡 Quick: /cancel"
            )
            await _track_wiz(state, sent.message_id)
        return
    except Exception as exc:
        await callback.answer(str(exc), show_alert=True)
        return
    data = await state.get_data()
    port = int(data.get("ssh_port", 22))
    ssh_manager.open_session(
        callback.from_user.id,
        host=data["ssh_host"],
        username=data["ssh_user"],
        port=port,
        private_key_pem=priv_pem,
    )
    await _clean_wiz(callback.message, data.get("wizard_msg_ids", []))
    await state.set_state(InstanceActionStates.ssh_connected)
    await callback.answer("Connected with Vault key!")
    if callback.message is not None:
        await callback.message.answer(
            f"🔐 SSH Terminal ready: <code>{html.escape(data['ssh_user'])}@"
            f"{html.escape(data['ssh_host'])}:{port}</code> (Vault key)\n"
            "Send any shell command to run, or tap Close / send /exit to wipe key.",
            parse_mode="HTML",
            reply_markup=build_ssh_session_keyboard(),
        )


@router.callback_query(
    InstanceActionStates.waiting_console_ssh_key, F.data.startswith("instcon:vault:")
)
async def console_with_vault_key(
    callback: CallbackQuery,
    state: FSMContext,
    compute_service: ComputeService,
    account_service: AccountService,
    key_vault: SshKeyVaultService,
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    key_id = callback.data.split(":", maxsplit=2)[2]
    data = await state.get_data()
    await state.clear()
    try:
        rec = await key_vault.get_key(callback.from_user.id, key_id)
        conn = await compute_service.create_console_connection(
            callback.from_user.id, data["target_instance_id"], rec.public_key
        )
        await callback.answer("Console created!")
        if callback.message is not None:
            await callback.message.answer(
                "<b>Serial Console Created!</b>\n"
                f"• Fingerprint: <code>{html.escape(conn.fingerprint)}</code>\n"
                f"• SSH Command (tap to copy):\n"
                f"<pre>{html.escape(conn.connection_string)}</pre>",
                parse_mode="HTML",
                reply_markup=build_instance_control_keyboard(data["short_id"]),
            )
    except (DomainError, OciError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.message(InstanceActionStates.waiting_vault_unlock_for_ssh)
async def unlock_vault_and_connect_ssh(
    message: Message,
    state: FSMContext,
    ssh_manager: SshSessionManager,
    key_vault: SshKeyVaultService,
) -> None:
    """Verify Vault Passphrase, delete message, unlock in RAM, and open SSH session."""
    if message.from_user is None:
        return
    pp = (message.text or "").strip()
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete vault unlock msg: %s", exc)

    if not await key_vault.unlock_vault(message.from_user.id, pp):
        await message.answer("❌ Incorrect Vault Passphrase. Try again (or /cancel):")
        return

    data = await state.get_data()
    key_id = data.get("pending_vault_key_id", "")
    try:
        priv_pem = await key_vault.get_decrypted_private_key(message.from_user.id, key_id)
    except Exception as exc:
        await state.clear()
        await message.answer(f"Failed to load Vault key: {exc}")
        return

    port = int(data.get("ssh_port", 22))
    ssh_manager.open_session(
        message.from_user.id,
        host=data["ssh_host"],
        username=data["ssh_user"],
        port=port,
        private_key_pem=priv_pem,
    )
    await _clean_wiz(message, data.get("wizard_msg_ids", []))
    await state.set_state(InstanceActionStates.ssh_connected)
    await message.answer(
        f"🔓 Vault unlocked &amp; 🔐 SSH Terminal ready: "
        f"<code>{html.escape(data['ssh_user'])}@{html.escape(data['ssh_host'])}:{port}</code>\n"
        "Send any shell command to run, or tap Close / send /exit to wipe key.",
        parse_mode="HTML",
        reply_markup=build_ssh_session_keyboard(),
    )


@router.callback_query(F.data == "ssh:close")
async def close_ssh_callback(
    callback: CallbackQuery, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if callback.from_user is None:
        return
    ssh_manager.close_session(callback.from_user.id)
    await state.clear()
    await callback.answer("SSH closed & key wiped.")
    if callback.message is not None:
        await callback.message.answer("🔒 SSH session closed and private key wiped from memory.")


@router.callback_query(F.data == "ssh:cancel_cmd")
async def cancel_ssh_running_command(
    callback: CallbackQuery, ssh_manager: SshSessionManager
) -> None:
    if callback.from_user is None:
        return
    cancelled = ssh_manager.cancel_running_command(callback.from_user.id)
    await callback.answer("Cancelling command..." if cancelled else "No active command.")
    if not cancelled and callback.message is not None:
        await callback.message.edit_text(
            "🛑 No running SSH command.",
            reply_markup=build_ssh_session_keyboard(),
        )


@router.message(InstanceActionStates.ssh_connected)
async def execute_ssh_command(
    message: Message, state: FSMContext, ssh_manager: SshSessionManager
) -> None:
    if message.from_user is None:
        return
    user_id = message.from_user.id
    cmd = (message.text or "").strip()
    if cmd.lower() in ("/exit", "/close", "exit"):
        ssh_manager.close_session(user_id)
        await state.clear()
        await message.answer("🔒 SSH session closed and private key wiped from memory.")
        return
    if cmd.lower() == "/cancel":
        if ssh_manager.cancel_running_command(user_id):
            await message.answer(
                "🛑 Cancelling running SSH command...",
                reply_markup=build_ssh_session_keyboard(),
            )
        else:
            await message.answer(
                "No SSH command is currently running. Send a command or tap Close / /exit.",
                reply_markup=build_ssh_session_keyboard(),
            )
        return

    cancel_kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🛑 Cancel Command", callback_data="ssh:cancel_cmd"),
                InlineKeyboardButton(text="🔒 Close SSH", callback_data="ssh:close"),
            ]
        ]
    )
    wait_msg = await message.answer(
        "⏳ Running SSH command, please wait...", reply_markup=cancel_kb
    )

    async def _exec_bg() -> None:
        cur_task = asyncio.current_task()
        try:
            exit_code, output = await ssh_manager.run_command(user_id, cmd)
            chunk_size = 3400
            chunks = [
                output[i : i + chunk_size] for i in range(0, max(1, len(output)), chunk_size)
            ][:4]
            total_parts = len(chunks)
            for idx, chunk in enumerate(chunks):
                part_lbl = f" (Part {idx + 1}/{total_parts})" if total_parts > 1 else ""
                is_last = idx == total_parts - 1
                markup = build_ssh_session_keyboard() if is_last else None
                body_html = f"<b>Exit {exit_code}{part_lbl}:</b>\n<pre>{html.escape(chunk)}</pre>"
                if idx == 0:
                    await wait_msg.edit_text(body_html, parse_mode="HTML", reply_markup=markup)
                else:
                    await message.answer(body_html, parse_mode="HTML", reply_markup=markup)
        except asyncio.CancelledError:
            try:
                await wait_msg.edit_text(
                    "🛑 SSH command cancelled.",
                    reply_markup=build_ssh_session_keyboard(),
                )
            except Exception as exc:
                logging.getLogger(__name__).debug("Cancel edit skipped: %s", exc)
        except Exception as exc:
            try:
                await wait_msg.edit_text(
                    f"SSH error: {html.escape(str(exc))}",
                    parse_mode="HTML",
                    reply_markup=build_ssh_session_keyboard(),
                )
            except Exception as exc2:
                logging.getLogger(__name__).debug("Error edit skipped: %s", exc2)
        finally:
            if cur_task is not None:
                ssh_manager.clear_running_task(user_id, cur_task)

    task = asyncio.create_task(_exec_bg(), name=f"ssh-cmd-{user_id}")
    ssh_manager.register_running_task(user_id, task)


@router.message(InstanceActionStates.waiting_new_name)
async def apply_instance_rename(
    message: Message, state: FSMContext, compute_service: ComputeService
) -> None:
    """Rename an existing OCI instance via UpdateInstance."""
    if message.from_user is None:
        return
    new_name = (message.text or "").strip()
    if not new_name or len(new_name) > 64:
        await message.answer("Name must be 1–64 characters. Try again:")
        return
    data = await state.get_data()
    await state.clear()
    try:
        await compute_service.update_instance(
            message.from_user.id, data["target_instance_id"], display_name=new_name
        )
        await message.answer(
            f"Renamed instance to '{new_name}'.",
            reply_markup=build_instance_control_keyboard(data["short_id"]),
        )
    except (DomainError, OciError) as exc:
        await message.answer(f"Failed to rename instance: {exc}")


@router.message(InstanceActionStates.waiting_console_ssh_key)
async def apply_console_connection(
    message: Message, state: FSMContext, compute_service: ComputeService
) -> None:
    """Create a serial console connection for the selected instance."""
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
        logging.getLogger(__name__).warning("Could not delete console SSH key message: %s", exc)

    if not (ssh_key.startswith("ssh-rsa ") or ssh_key.startswith("ssh-ed25519 ")):
        await message.answer(
            "Invalid SSH public key. Must start with 'ssh-rsa ' or 'ssh-ed25519 ':"
        )
        return
    data = await state.get_data()
    await state.clear()
    try:
        conn = await compute_service.create_console_connection(
            message.from_user.id, data["target_instance_id"], ssh_key
        )
        await message.answer(
            "<b>Serial Console Created!</b>\n"
            f"• Fingerprint: <code>{html.escape(conn.fingerprint)}</code>\n"
            f"• SSH Command (tap to copy):\n"
            f"<pre>{html.escape(conn.connection_string)}</pre>",
            parse_mode="HTML",
            reply_markup=build_instance_control_keyboard(data["short_id"]),
        )
    except (DomainError, OciError) as exc:
        await message.answer(f"Failed to create console connection: {exc}")


@router.callback_query(F.data.startswith("vnic:"))
async def handle_vnic_action(
    callback: CallbackQuery, state: FSMContext, compute_service: ComputeService
) -> None:
    """Attach or detach VNICs from an instance."""
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":", maxsplit=2)
    if len(parts) != 3:
        await callback.answer("Invalid VNIC action.", show_alert=True)
        return

    op, suffix = parts[1], parts[2]
    try:
        instances = await compute_service.list_instances(callback.from_user.id)
        if op in ("attach", "subpage"):
            sub_parts = suffix.split(":", maxsplit=1)
            inst_short = sub_parts[0]
            page = (
                int(sub_parts[1])
                if op == "subpage" and len(sub_parts) > 1 and sub_parts[1].isdigit()
                else 0
            )
            target = next((i for i in instances if i.instance_id.endswith(inst_short)), None)
            if target is None:
                await callback.answer("Instance not found.", show_alert=True)
                return
            subnets = await compute_service.list_subnets(callback.from_user.id)
            await state.update_data(
                vnic_subnets=[
                    {
                        "id": s.subnet_id,
                    }
                    for s in subnets
                ]
            )
            page_size = 8
            total_pages = max(1, (len(subnets) + page_size - 1) // page_size)
            page = max(0, min(page, total_pages - 1))
            rows: list[list[InlineKeyboardButton]] = [
                [
                    InlineKeyboardButton(
                        text="✨ Auto (Default Public Subnet)",
                        callback_data=f"vnic:doattach:{inst_short}:auto",
                    )
                ]
            ]
            for idx in range(page * page_size, min(len(subnets), (page + 1) * page_size)):
                s = subnets[idx]
                vis = "Public" if s.is_public else "Private"
                rows.append(
                    [
                        InlineKeyboardButton(
                            text=f"🌐 {s.display_name} ({s.cidr_block}) [{vis}]",
                            callback_data=f"vnic:doattach:{inst_short}:{idx}",
                        )
                    ]
                )
            nav: list[InlineKeyboardButton] = []
            if page > 0:
                nav.append(
                    InlineKeyboardButton(
                        text="◀️ Prev", callback_data=f"vnic:subpage:{inst_short}:{page - 1}"
                    )
                )
            if page + 1 < total_pages:
                nav.append(
                    InlineKeyboardButton(
                        text="Next ▶️", callback_data=f"vnic:subpage:{inst_short}:{page + 1}"
                    )
                )
            if nav:
                rows.append(nav)
            rows.append(
                [
                    InlineKeyboardButton(
                        text="⬅️ Back to VNICs", callback_data=f"inst:VNICS:{inst_short}"
                    )
                ]
            )
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"<b>🌐 Select Subnet for Secondary VNIC</b> "
                    f"({html.escape(target.display_name)}):",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
                )
            return
        elif op == "doattach":
            sub_parts = suffix.split(":", maxsplit=1)
            inst_short = sub_parts[0]
            choice = sub_parts[1] if len(sub_parts) > 1 else "auto"
            target = next((i for i in instances if i.instance_id.endswith(inst_short)), None)
            if target is None:
                await callback.answer("Instance not found.", show_alert=True)
                return
            data = await state.get_data()
            sub_list = data.get("vnic_subnets") or []
            subnet_id = None if choice == "auto" else sub_list[int(choice)]["id"]
            att_id = await compute_service.attach_vnic(
                callback.from_user.id, target.instance_id, subnet_id=subnet_id
            )
            await callback.answer(f"Attached VNIC ({att_id[-10:]}).")
            updated_vnics = await compute_service.list_vnics(
                callback.from_user.id, target.instance_id
            )
            if callback.message is not None:
                vnic_lines = "\n".join(
                    f"• {html.escape(v.display_name)}: "
                    f"<code>{html.escape(v.public_ip or 'N/A')}</code>"
                    for v in updated_vnics
                )
                await callback.message.edit_text(
                    f"✅ Attached Secondary VNIC\n\n{vnic_lines}",
                    parse_mode="HTML",
                    reply_markup=build_vnics_keyboard(inst_short, updated_vnics),
                )
            return
        elif op == "rotip":
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Rotate IP",
                                callback_data=f"vnic:do_rotip:{suffix}",
                            ),
                            InlineKeyboardButton(text="❌ Cancel", callback_data="inst:LIST:0"),
                        ]
                    ]
                )
                await callback.message.edit_text(
                    "⚠️ <b>Confirm Rotate Ephemeral Public IP</b>\n\n"
                    "This deletes the current ephemeral public IP and assigns a new random one. "
                    "Active SSH connections will drop.",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return
        elif op == "do_rotip":
            for inst in instances:
                vnics = await compute_service.list_vnics(callback.from_user.id, inst.instance_id)
                match = next((v for v in vnics if v.vnic_id.endswith(suffix)), None)
                if match is not None:
                    new_ip = await compute_service.rotate_vnic_public_ip(
                        callback.from_user.id, match.vnic_id
                    )
                    await callback.answer(f"New IP: {new_ip}", show_alert=True)
                    updated_vnics = await compute_service.list_vnics(
                        callback.from_user.id, inst.instance_id
                    )
                    if callback.message is not None:
                        vnic_lines = "\n".join(
                            f"• {html.escape(v.display_name)}: "
                            f"<code>{html.escape(v.public_ip or 'N/A')}</code>"
                            for v in updated_vnics
                        )
                        await callback.message.edit_text(
                            f"✅ Rotated Public IP to <code>{html.escape(new_ip)}</code>\n\n"
                            f"{vnic_lines}",
                            parse_mode="HTML",
                            reply_markup=build_vnics_keyboard(
                                inst.instance_id[-12:], updated_vnics
                            ),
                        )
                    return
            await callback.answer("VNIC not found.", show_alert=True)
            return
        elif op == "detach":
            for inst in instances:
                vnics = await compute_service.list_vnics(callback.from_user.id, inst.instance_id)
                match = next((v for v in vnics if v.attachment_id.endswith(suffix)), None)
                if match is not None:
                    await callback.answer()
                    short_inst = inst.instance_id[-12:]
                    kb = InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="✅ Confirm Detach",
                                    callback_data=f"vnic:do_detach:{suffix}",
                                ),
                                InlineKeyboardButton(
                                    text="❌ Cancel",
                                    callback_data=f"inst:VNICS:{short_inst}",
                                ),
                            ]
                        ]
                    )
                    if callback.message is not None:
                        await callback.message.edit_text(
                            f"⚠️ <b>Confirm Detach VNIC</b>\n\n"
                            f"Detach <code>{html.escape(match.display_name)}</code> "
                            f"({html.escape(match.private_ip or 'N/A')})?",
                            parse_mode="HTML",
                            reply_markup=kb,
                        )
                    return
            await callback.answer("VNIC attachment not found.", show_alert=True)
        elif op == "do_detach":
            for inst in instances:
                vnics = await compute_service.list_vnics(callback.from_user.id, inst.instance_id)
                match = next((v for v in vnics if v.attachment_id.endswith(suffix)), None)
                if match is not None:
                    await compute_service.detach_vnic(callback.from_user.id, match.attachment_id)
                    await callback.answer(f"Detached VNIC {match.display_name}.")
                    if callback.message is not None:
                        await callback.message.edit_text(
                            f"✅ Detached VNIC <code>{html.escape(match.display_name)}</code>.",
                            parse_mode="HTML",
                            reply_markup=InlineKeyboardMarkup(
                                inline_keyboard=[
                                    [
                                        InlineKeyboardButton(
                                            text="⬅️ Back to Instance",
                                            callback_data=f"inst:VIEW:{inst.instance_id[-12:]}",
                                        )
                                    ]
                                ]
                            ),
                        )
                    return
            await callback.answer("VNIC attachment not found.", show_alert=True)
    except (DomainError, OciError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.callback_query(F.data.startswith("instperf:"))
async def handle_instance_performance_window(
    callback: CallbackQuery, compute_service: ComputeService
) -> None:
    """Switch OCI Monitoring time window (1h / 6h / 24h / 7d) or refresh metrics."""
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":", maxsplit=2)
    if len(parts) != 3:
        await callback.answer("Invalid performance action.", show_alert=True)
        return
    window_label, short_id = parts[1], parts[2]
    window_minutes = _PERF_WINDOWS.get(window_label, 60)
    user_id = callback.from_user.id
    await callback.answer("⏳ Fetching metrics...")
    if callback.message is not None:
        try:
            await callback.message.edit_text(
                f"⏳ Fetching OCI performance metrics ({window_label}), please wait..."
            )
        except Exception as exc:
            logging.getLogger(__name__).debug("Perf loading skipped: %s", exc)
    try:
        instances = await compute_service.list_instances(user_id)
        target = next((i for i in instances if i.instance_id.endswith(short_id)), None)
        if target is None:
            await callback.answer("Instance no longer exists.", show_alert=True)
            return
        details = await compute_service.get_instance_details(user_id, target.instance_id)
        perf = await compute_service.get_instance_performance(
            user_id,
            target.instance_id,
            details.compartment_id,
            window_minutes=window_minutes,
            window_label=window_label,
        )
        await callback.answer()
        if callback.message is not None:
            await callback.message.edit_text(
                _format_performance_panel(details, perf),
                parse_mode="HTML",
                reply_markup=build_instance_performance_keyboard(short_id, window_label),
            )
    except (DomainError, OciError) as exc:
        await callback.answer(f"Performance check failed: {exc}", show_alert=True)


def _format_seclist_panel(sl, short_id: str) -> tuple[str, InlineKeyboardMarkup]:
    egress_rules = getattr(sl, "egress_rules", [])
    lines = [
        f"<b>🛡️ Security List: {html.escape(sl.display_name)}</b>",
        f"• Ingress: {len(sl.ingress_rules)} | Egress: {len(egress_rules)}\n",
    ]
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(text="➕ Add Ingress", callback_data=f"sec:add:IN:{short_id}"),
            InlineKeyboardButton(text="➕ Add Egress", callback_data=f"sec:add:OUT:{short_id}"),
        ]
    ]
    proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP", "all": "ALL"}
    if sl.ingress_rules:
        lines.append("<b>Ingress Rules:</b>")
    for r in sl.ingress_rules[:8]:
        proto_lbl = proto_map.get(r.protocol, r.protocol)
        if r.port_min is not None:
            ports = f":{r.port_min}" if r.port_min == r.port_max else f":{r.port_min}-{r.port_max}"
        else:
            ports = ""
        lines.append(f"• [IN {r.index}] {proto_lbl}{ports} ← <code>{html.escape(r.cidr)}</code>")
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🗑️ Del IN[{r.index}] {proto_lbl}{ports} ({r.cidr})",
                    callback_data=f"sec:del:IN:{short_id}:{r.index}",
                )
            ]
        )
    if egress_rules:
        lines.append("\n<b>Egress Rules:</b>")
    for r in egress_rules[:8]:
        proto_lbl = proto_map.get(r.protocol, r.protocol)
        if r.port_min is not None:
            ports = f":{r.port_min}" if r.port_min == r.port_max else f":{r.port_min}-{r.port_max}"
        else:
            ports = ""
        lines.append(f"• [OUT {r.index}] {proto_lbl}{ports} → <code>{html.escape(r.cidr)}</code>")
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🗑️ Del OUT[{r.index}] {proto_lbl}{ports} ({r.cidr})",
                    callback_data=f"sec:del:OUT:{short_id}:{r.index}",
                )
            ]
        )
    rows.append([InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VIEW:{short_id}")])
    return "\n".join(lines), InlineKeyboardMarkup(inline_keyboard=rows)


def _format_volumes_panel(
    inst_name: str, vols: list, total_gb: int, short_id: str
) -> tuple[str, InlineKeyboardMarkup]:
    quota_warn = " ⚠️ Exceeds 200 GB Free Tier!" if total_gb > 200 else ""
    lines = [
        f"<b>💾 Volumes for {html.escape(inst_name)}</b>",
        f"• Always Free Storage Quota: <b>{total_gb} / 200 GB</b>{quota_warn}\n",
    ]
    rows: list[list[InlineKeyboardButton]] = []
    for v in vols:
        kind = "Boot" if v.is_boot else "Block"
        lines.append(
            f"• [{kind}] <b>{html.escape(v.display_name)}</b> — "
            f"{v.size_gb} GB ({v.lifecycle_state})"
        )
        bflag = "1" if v.is_boot else "0"
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"💾 [{kind}] {v.display_name[:22]} ({v.size_gb}GB)",
                    callback_data=f"vol:view:{bflag}:{short_id}:{v.volume_id[-16:]}",
                )
            ]
        )
    rows.append([InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VIEW:{short_id}")])
    return "\n".join(lines), InlineKeyboardMarkup(inline_keyboard=rows)


def _format_sched_panel(
    inst_name: str, scheds: list, short_id: str
) -> tuple[str, InlineKeyboardMarkup]:
    lines = [
        f"<b>⏰ Power Schedules: {html.escape(inst_name)}</b>",
        "Daily recurring schedules run in the configured system timezone.\n",
    ]
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text="➕ Daily Start", callback_data=f"sched:add:START:{short_id}"
            ),
            InlineKeyboardButton(
                text="➕ Daily Stop", callback_data=f"sched:add:SOFTSTOP:{short_id}"
            ),
        ]
    ]
    if not scheds:
        lines.append("<i>No schedules configured for this instance.</i>")
    for s in scheds:
        st = "🟢 ON" if s.enabled else "⏸️ OFF"
        lines.append(f"• {st} <b>{s.action.value}</b> daily at <code>{s.time_hhmm}</code>")
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{st} {s.action.value} @ {s.time_hhmm}",
                    callback_data=f"sched:tog:{s.id}:{short_id}",
                ),
                InlineKeyboardButton(
                    text="🗑️", callback_data=f"sched:del:{s.id}:{short_id}"
                ),
            ]
        )
    rows.append([InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VIEW:{short_id}")])
    return "\n".join(lines), InlineKeyboardMarkup(inline_keyboard=rows)


@router.callback_query(F.data.startswith("sec:"))
async def handle_seclist_callback(
    callback: CallbackQuery, state: FSMContext, compute_service: ComputeService
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":")
    op = parts[1]
    dir_code = parts[2]
    direction = "EGRESS" if dir_code == "OUT" else "INGRESS"
    short_id = parts[3]
    user_id = callback.from_user.id
    try:
        instances = await compute_service.list_instances(user_id)
        target = next((i for i in instances if i.instance_id.endswith(short_id)), None)
        if target is None:
            await callback.answer("Instance not found.", show_alert=True)
            return
        sl = await compute_service.get_instance_security_list(user_id, target.instance_id)
        if op == "add":
            await state.update_data(
                sec_list_id=sl.security_list_id,
                sec_inst_id=target.instance_id,
                sec_short=short_id,
                sec_dir=direction,
            )
            await state.set_state(InstanceActionStates.waiting_sec_rule)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    f"Enter <b>{direction}</b> rule: "
                    "<code>PROTOCOL PORT_OR_RANGE CIDR</code>\n"
                    "Examples:\n"
                    "• <code>TCP 8080 0.0.0.0/0</code>\n"
                    "• <code>UDP 51820 0.0.0.0/0</code>\n"
                    "• <code>ALL * 0.0.0.0/0</code>",
                    parse_mode="HTML",
                )
            return
        if op == "del":
            idx = int(parts[4])
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete Rule",
                                callback_data=f"sec:do_del:{dir_code}:{short_id}:{idx}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"inst:SECLIST:{short_id}"
                            ),
                        ]
                    ]
                )
                await callback.message.edit_text(
                    f"⚠️ Delete {direction} rule <b>[{idx}]</b> from "
                    f"<code>{html.escape(sl.display_name)}</code>?",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return
        if op == "do_del":
            idx = int(parts[4])
            await compute_service.remove_security_rule(
                user_id, sl.security_list_id, direction, idx
            )
            await callback.answer("Rule removed.")
            sl = await compute_service.get_instance_security_list(user_id, target.instance_id)
            if callback.message is not None:
                text, kb = _format_seclist_panel(sl, short_id)
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
    except (DomainError, OciError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.message(InstanceActionStates.waiting_sec_rule)
async def receive_sec_rule(
    message: Message, state: FSMContext, compute_service: ComputeService
) -> None:
    if message.from_user is None:
        return
    parts = (message.text or "").strip().split()
    if len(parts) < 2:
        await message.answer("Format: <code>TCP 8080 0.0.0.0/0</code>", parse_mode="HTML")
        return
    proto_raw = parts[0].upper()
    proto_map = {"TCP": "6", "UDP": "17", "ICMP": "1", "ALL": "all"}
    protocol = proto_map.get(proto_raw, proto_raw)
    port_part = parts[1]
    cidr = parts[2] if len(parts) > 2 else "0.0.0.0/0"
    p_min: int | None = None
    p_max: int | None = None
    if protocol in ("6", "17") and port_part != "*":
        if "-" in port_part:
            a, b = port_part.split("-", maxsplit=1)
            p_min, p_max = int(a), int(b)
        else:
            p_min = p_max = int(port_part)
    data = await state.get_data()
    direction = data.get("sec_dir", "INGRESS")
    await state.clear()
    try:
        await compute_service.add_security_rule(
            message.from_user.id,
            data["sec_list_id"],
            direction=direction,
            protocol=protocol,
            cidr=cidr,
            port_min=p_min,
            port_max=p_max,
        )
        sl = await compute_service.get_instance_security_list(
            message.from_user.id, data["sec_inst_id"]
        )
        text, kb = _format_seclist_panel(sl, data["sec_short"])
        await message.answer(f"✅ Rule added.\n\n{text}", parse_mode="HTML", reply_markup=kb)
    except (DomainError, OciError, ValueError) as exc:
        await message.answer(f"Failed to add rule: {exc}")


@router.callback_query(F.data.startswith("vol:"))
async def handle_volume_callback(
    callback: CallbackQuery, state: FSMContext, compute_service: ComputeService
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":")
    op = parts[1]
    bflag = parts[2]
    is_boot = bflag == "1"
    short_id = parts[3]
    suffix = parts[4]
    user_id = callback.from_user.id
    try:
        instances = await compute_service.list_instances(user_id)
        target = next((i for i in instances if i.instance_id.endswith(short_id)), None)
        if target is None:
            await callback.answer("Instance not found.", show_alert=True)
            return
        vols, total_gb = await compute_service.list_instance_volumes(user_id, target.instance_id)
        if op == "view":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None:
                await callback.answer("Volume not found.", show_alert=True)
                return
            await callback.answer()
            kind = "Boot Volume" if vol.is_boot else "Block Volume"
            v_rows: list[list[InlineKeyboardButton]] = [
                [
                    InlineKeyboardButton(
                        text="📦 Backups",
                        callback_data=f"vol:bk:{bflag}:{short_id}:{suffix}",
                    ),
                    InlineKeyboardButton(
                        text="📏 Resize (GB)",
                        callback_data=f"vol:resize:{bflag}:{short_id}:{suffix}",
                    ),
                ],
                [
                    InlineKeyboardButton(
                        text="✏️ Rename",
                        callback_data=f"vol:rename:{bflag}:{short_id}:{suffix}",
                    ),
                ],
            ]
            if not vol.is_boot and vol.attachment_id:
                v_rows[1].append(
                    InlineKeyboardButton(
                        text="🔌 Detach Volume",
                        callback_data=f"vol:detach:{bflag}:{short_id}:{suffix}",
                    )
                )
            v_rows.append(
                [
                    InlineKeyboardButton(
                        text="⬅️ Back to Volumes", callback_data=f"inst:VOLS:{short_id}"
                    )
                ]
            )
            if callback.message is not None:
                await callback.message.edit_text(
                    f"<b>💾 {kind}: {html.escape(vol.display_name)}</b>\n"
                    f"• Size: <b>{vol.size_gb} GB</b> (Account Total: {total_gb} / 200 GB)\n"
                    f"• State: <b>{html.escape(vol.lifecycle_state)}</b>\n"
                    f"• OCID: <code>{html.escape(vol.volume_id[-24:])}</code>",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(inline_keyboard=v_rows),
                )
            return
        if op == "resize":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None:
                await callback.answer("Volume not found.", show_alert=True)
                return
            await state.update_data(
                vol_id=vol.volume_id,
                vol_is_boot=vol.is_boot,
                vol_cur_gb=vol.size_gb,
                vol_short=short_id,
                vol_inst_id=target.instance_id,
            )
            await state.set_state(InstanceActionStates.waiting_vol_size)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    f"Current size of <b>{html.escape(vol.display_name)}</b> is "
                    f"<b>{vol.size_gb} GB</b> (Account total: {total_gb}/200 GB).\n"
                    "Enter new larger size in GB (e.g., <code>100</code>), or /cancel:",
                    parse_mode="HTML",
                )
            return
        if op == "rename":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None:
                await callback.answer("Volume not found.", show_alert=True)
                return
            await state.update_data(
                vol_id=vol.volume_id,
                vol_is_boot=vol.is_boot,
                vol_short=short_id,
            )
            await state.set_state(InstanceActionStates.waiting_vol_name)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    f"Enter new name for volume <b>{html.escape(vol.display_name)}</b> "
                    "(or /cancel):",
                    parse_mode="HTML",
                )
            return
        if op == "detach":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None or vol.is_boot or not vol.attachment_id:
                await callback.answer(
                    "Only attached Block Volumes can be detached.", show_alert=True
                )
                return
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Detach Volume</b>\n\n"
                    f"Detach <code>{html.escape(vol.display_name)}</code> from instance?",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="✅ Confirm Detach",
                                    callback_data=f"vol:dodetach:{bflag}:{short_id}:{suffix}",
                                ),
                                InlineKeyboardButton(
                                    text="❌ Cancel",
                                    callback_data=f"vol:view:{bflag}:{short_id}:{suffix}",
                                ),
                            ]
                        ]
                    ),
                )
            return
        if op == "dodetach":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None or not vol.attachment_id:
                await callback.answer("Volume attachment not found.", show_alert=True)
                return
            await compute_service.detach_volume(user_id, vol.attachment_id)
            await callback.answer("Volume detach requested!", show_alert=True)
            if callback.message is not None:
                await callback.message.edit_text(
                    f"🔌 Detaching volume <code>{html.escape(vol.display_name)}</code>.",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="⬅️ Back to Volumes",
                                    callback_data=f"inst:VOLS:{short_id}",
                                )
                            ]
                        ]
                    ),
                )
            return
        if op == "bk":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None:
                await callback.answer("Volume not found.", show_alert=True)
                return
            bkps = await compute_service.list_volume_backups(user_id, vol.volume_id, is_boot)
            await callback.answer()
            lines = [f"<b>📦 Backups for {html.escape(vol.display_name)}</b>\n"]
            rows: list[list[InlineKeyboardButton]] = [
                [
                    InlineKeyboardButton(
                        text="➕ Create Incremental Backup",
                        callback_data=f"vol:bknew:{bflag}:{short_id}:{suffix}",
                    )
                ]
            ]
            if not bkps:
                lines.append("<i>No backups found.</i>")
            for b in bkps[:8]:
                lines.append(
                    f"• {html.escape(b.display_name)} ({b.size_gb}GB) · {b.lifecycle_state}"
                )
                rows.append(
                    [
                        InlineKeyboardButton(
                            text=f"🗑️ Del {b.display_name[:26]}",
                            callback_data=f"vol:bkdel:{bflag}:{short_id}:{b.backup_id[-16:]}",
                        )
                    ]
                )
            rows.append(
                [InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VOLS:{short_id}")]
            )
            if callback.message is not None:
                await callback.message.edit_text(
                    "\n".join(lines),
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
                )
            return
        if op == "bknew":
            vol = next((v for v in vols if v.volume_id.endswith(suffix)), None)
            if vol is None:
                await callback.answer("Volume not found.", show_alert=True)
                return
            await callback.answer("⏳ Creating backup...")
            bname = f"{vol.display_name[:20]}-{datetime.now(timezone.utc).strftime('%m%d-%H%M')}"
            b = await compute_service.create_volume_backup(user_id, vol.volume_id, is_boot, bname)
            if callback.message is not None:
                await callback.message.edit_text(
                    f"✅ Backup requested: <code>{html.escape(b.display_name)}</code> "
                    f"({b.lifecycle_state})",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="⬅️ Back to Volumes",
                                    callback_data=f"inst:VOLS:{short_id}",
                                )
                            ]
                        ]
                    ),
                )
            return
        if op == "bkdel":
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete Backup",
                                callback_data=f"vol:bkdodel:{bflag}:{short_id}:{suffix}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel", callback_data=f"inst:VOLS:{short_id}"
                            ),
                        ]
                    ]
                )
                await callback.message.edit_text(
                    "⚠️ Confirm deleting this volume backup?", reply_markup=kb
                )
            return
        if op == "bkdodel":
            for v in vols:
                if v.is_boot != is_boot:
                    continue
                bkps = await compute_service.list_volume_backups(user_id, v.volume_id, is_boot)
                match = next((b for b in bkps if b.backup_id.endswith(suffix)), None)
                if match is not None:
                    await compute_service.delete_volume_backup(user_id, match.backup_id, is_boot)
                    await callback.answer("Backup deleted.", show_alert=True)
                    if callback.message is not None:
                        await callback.message.edit_text(
                            "✅ Backup deleted.",
                            reply_markup=InlineKeyboardMarkup(
                                inline_keyboard=[
                                    [
                                        InlineKeyboardButton(
                                            text="⬅️ Back to Volumes",
                                            callback_data=f"inst:VOLS:{short_id}",
                                        )
                                    ]
                                ]
                            ),
                        )
                    return
            await callback.answer("Backup not found.", show_alert=True)
    except (DomainError, OciError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.callback_query(F.data.startswith("sched:"))
async def handle_sched_callback(
    callback: CallbackQuery,
    state: FSMContext,
    compute_service: ComputeService,
    vm_schedule_service: VmScheduleService,
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":")
    op = parts[1]
    user_id = callback.from_user.id
    try:
        if op == "add":
            action_name, short_id = parts[2], parts[3]
            instances = await compute_service.list_instances(user_id)
            target = next((i for i in instances if i.instance_id.endswith(short_id)), None)
            if target is None:
                await callback.answer("Instance not found.", show_alert=True)
                return
            await state.update_data(
                sched_action=action_name,
                sched_inst_id=target.instance_id,
                sched_inst_name=target.display_name,
                sched_short=short_id,
            )
            await state.set_state(InstanceActionStates.waiting_schedule_time)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    f"Enter daily time (24h <code>HH:MM</code>) to run <b>{action_name}</b> "
                    f"on <code>{html.escape(target.display_name)}</code> "
                    "(e.g., <code>08:00</code> or <code>23:30</code>):\n💡 Quick: /cancel",
                    parse_mode="HTML",
                )
            return
        sched_id, short_id = parts[2], parts[3]
        if op == "tog":
            await vm_schedule_service.toggle_schedule(user_id, sched_id)
            await callback.answer("Toggled schedule.")
        elif op == "del":
            await vm_schedule_service.delete_schedule(user_id, sched_id)
            await callback.answer("Deleted schedule.")
        instances = await compute_service.list_instances(user_id)
        target = next((i for i in instances if i.instance_id.endswith(short_id)), None)
        if target is not None and callback.message is not None:
            scheds = await vm_schedule_service.list_schedules(
                user_id, instance_id=target.instance_id
            )
            text, kb = _format_sched_panel(target.display_name, scheds, short_id)
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
    except (DomainError, OciError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.message(InstanceActionStates.waiting_schedule_time)
async def receive_schedule_time(
    message: Message,
    state: FSMContext,
    account_service: AccountService,
    vm_schedule_service: VmScheduleService,
) -> None:
    if message.from_user is None:
        return
    data = await state.get_data()
    try:
        acc = await account_service.get_active_account(message.from_user.id)
        await vm_schedule_service.create_schedule(
            telegram_user_id=message.from_user.id,
            account_id=acc.id,
            instance_id=data["sched_inst_id"],
            instance_name=data["sched_inst_name"],
            action=InstanceAction(data["sched_action"]),
            time_hhmm=(message.text or "").strip(),
        )
        await state.clear()
        scheds = await vm_schedule_service.list_schedules(
            message.from_user.id, instance_id=data["sched_inst_id"]
        )
        text, kb = _format_sched_panel(data["sched_inst_name"], scheds, data["sched_short"])
        await message.answer(f"✅ Schedule saved.\n\n{text}", parse_mode="HTML", reply_markup=kb)
    except DomainError as exc:
        await message.answer(f"{exc} Please try again:")


@router.message(InstanceActionStates.waiting_vol_size)
async def receive_new_vol_size(
    message: Message, state: FSMContext, compute_service: ComputeService
) -> None:
    if message.from_user is None:
        return
    raw = (message.text or "").strip()
    if raw in ("/cancel", "/exit"):
        await state.clear()
        await message.answer("Volume resize cancelled.")
        return
    data = await state.get_data()
    cur_gb = int(data.get("vol_cur_gb", 0))
    if not raw.isdigit() or int(raw) <= cur_gb:
        await message.answer(f"Enter an integer larger than {cur_gb} GB:")
        return
    new_gb = int(raw)
    await state.clear()
    try:
        v = await compute_service.resize_volume(
            message.from_user.id, data["vol_id"], bool(data["vol_is_boot"]), new_gb
        )
        await message.answer(
            f"✅ Volume <b>{html.escape(v.display_name)}</b> resized to <b>{v.size_gb} GB</b>.",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="⬅️ Back to Volumes",
                            callback_data=f"inst:VOLS:{data['vol_short']}",
                        )
                    ]
                ]
            ),
        )
    except (DomainError, OciError) as exc:
        await message.answer(f"Failed to resize volume: {exc}")


@router.message(InstanceActionStates.waiting_vol_name)
async def receive_new_vol_name(
    message: Message, state: FSMContext, compute_service: ComputeService
) -> None:
    if message.from_user is None:
        return
    raw = (message.text or "").strip()
    if raw in ("/cancel", "/exit"):
        await state.clear()
        await message.answer("Volume rename cancelled.")
        return
    if not raw or len(raw) > 64:
        await message.answer("Volume name must be 1–64 characters:")
        return
    data = await state.get_data()
    await state.clear()
    try:
        v = await compute_service.rename_volume(
            message.from_user.id, data["vol_id"], bool(data["vol_is_boot"]), raw
        )
        await message.answer(
            f"✅ Volume renamed to <b>{html.escape(v.display_name)}</b>.",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="⬅️ Back to Volumes",
                            callback_data=f"inst:VOLS:{data['vol_short']}",
                        )
                    ]
                ]
            ),
        )
    except (DomainError, OciError) as exc:
        await message.answer(f"Failed to rename volume: {exc}")
