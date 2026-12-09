"""Per-user encrypted SSH Key Vault router (/vault) with optional user passphrase."""

from __future__ import annotations

import html
import io
import logging
from datetime import datetime
from typing import List
from zoneinfo import ZoneInfo

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

from oci_bot.application.services import SshKeyVaultService
from oci_bot.domain.models import DomainError, FeatureLockedError, SshKeyRecord
from oci_bot.presentation.middlewares.rate_limit import RuntimeState, send_single_panel

router = Router(name="vault")


class KeyVaultStates(StatesGroup):
    """FSM states for generating, uploading, or passphrase-protecting Vault keys."""

    waiting_gen_name = State()
    waiting_upload_name = State()
    waiting_upload_material = State()
    waiting_set_passphrase = State()
    waiting_unlock_passphrase = State()
    waiting_remove_passphrase = State()


def _build_vault_menu(
    keys: List[SshKeyRecord],
    has_passphrase: bool,
    is_unlocked: bool,
    page: int = 0,
    page_size: int = 8,
) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = []
    if not has_passphrase or is_unlocked:
        total_pages = max(1, (len(keys) + page_size - 1) // page_size)
        page = max(0, min(page, total_pages - 1))
        for k in keys[page * page_size : (page + 1) * page_size]:
            badge = "🔐 Pub+Priv" if k.has_private_key else "🔓 Pub Only"
            pp_tag = " · 🛡️" if k.is_passphrase_protected else ""
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"🔑 {k.name} [{k.key_type} · {badge}{pp_tag}]",
                        callback_data=f"kv:view:{k.id}",
                    )
                ]
            )
        nav: List[InlineKeyboardButton] = []
        if page > 0:
            nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"kv:page:{page - 1}"))
        if page + 1 < total_pages:
            nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"kv:page:{page + 1}"))
        if nav:
            rows.append(nav)
        rows.append(
            [
                InlineKeyboardButton(text="✨ Generate Ed25519", callback_data="kv:gen:ed25519"),
                InlineKeyboardButton(text="🛡️ Generate RSA-4096", callback_data="kv:gen:rsa4096"),
            ]
        )
        rows.append(
            [InlineKeyboardButton(text="📤 Upload Key (.pem/.pub)", callback_data="kv:upload")]
        )

    if not has_passphrase:
        rows.append(
            [InlineKeyboardButton(text="🔒 Set Vault Passphrase", callback_data="kv:pp_set")]
        )
    elif is_unlocked:
        rows.append(
            [
                InlineKeyboardButton(text="🔒 Lock Vault", callback_data="kv:pp_lock"),
                InlineKeyboardButton(text="🔑 Change Passphrase", callback_data="kv:pp_set"),
            ]
        )
        rows.append(
            [InlineKeyboardButton(text="🗑️ Remove Passphrase", callback_data="kv:pp_remove")]
        )
    else:
        rows.append([InlineKeyboardButton(text="🔓 Unlock Vault", callback_data="kv:pp_unlock")])

    rows.append([InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def _render_vault_panel(
    user_id: int, key_vault: SshKeyVaultService, page: int = 0
) -> tuple[str, InlineKeyboardMarkup]:
    keys = await key_vault.list_keys(user_id)
    has_pp = await key_vault.has_passphrase(user_id)
    unlocked = key_vault.is_unlocked(user_id)
    if has_pp and not unlocked:
        status = "🔒 Locked (User Passphrase + PBKDF2-AES-256-GCM)"
    elif has_pp:
        status = "🔓 Unlocked (User Passphrase Protected)"
    else:
        status = "🛡️ Active (Master AES-256-GCM)"
    text = (
        f"<b>Your Encrypted SSH Key Vault</b>\n"
        f"• Protection: {status}\n"
        f"• Stored Keys: {len(keys)}\n\n"
        "Tap a key to inspect/copy its public key, or manage vault security:"
    )
    return text, _build_vault_menu(keys, has_pp, unlocked, page=page)


@router.message(Command("vault"))
@router.message(F.text == "🔐 Vault")
async def list_vault_keys(
    message: Message,
    key_vault: SshKeyVaultService,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Display the user's encrypted SSH Key Vault."""
    if message.from_user is None:
        return
    try:
        text, kb = await _render_vault_panel(message.from_user.id, key_vault)
        await send_single_panel(
            message, runtime_state, "vault", text, parse_mode="HTML", reply_markup=kb
        )
    except FeatureLockedError as exc:
        await message.answer(f"🔒 {exc}")


@router.callback_query(F.data.startswith("kv:"))
async def handle_vault_callback(
    callback: CallbackQuery, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":")
    action = parts[1]
    user_id = callback.from_user.id

    try:
        if action in ("list", "page"):
            page = (
                int(parts[2]) if action == "page" and len(parts) > 2 and parts[2].isdigit() else 0
            )
            text, kb = await _render_vault_panel(user_id, key_vault, page=page)
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            return

        if action == "pp_set":
            await state.set_state(KeyVaultStates.waiting_set_passphrase)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter a new Vault Passphrase (min 6 chars). "
                    "Your message will be deleted immediately and all existing keys will be "
                    "re-encrypted with PBKDF2-HMAC-SHA256 + AES-256-GCM:\n💡 Quick: /cancel"
                )
            return

        if action == "pp_unlock":
            await state.set_state(KeyVaultStates.waiting_unlock_passphrase)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter your Vault Passphrase to unlock (message deleted immediately):\n"
                        "💡 Quick: /cancel"
                )
            return

        if action == "pp_lock":
            key_vault.lock_vault(user_id)
            text, kb = await _render_vault_panel(user_id, key_vault)
            await callback.answer("Vault locked & key wiped from RAM.")
            if callback.message is not None:
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
            return

        if action == "pp_remove":
            await state.set_state(KeyVaultStates.waiting_remove_passphrase)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter your current Vault Passphrase to verify and remove custom passphrase:\n"
                        "💡 Quick: /cancel"
                )
            return

        if action == "gendef":
            key_type = parts[2]
            default_name = (
                f"{key_type}-{datetime.now(ZoneInfo('Asia/Ho_Chi_Minh')).strftime('%Y%m%d-%H%M')}"
            )
            rec = await key_vault.generate_and_store_key(
                user_id, callback.from_user.username, name=default_name, key_type=key_type
            )
            await state.clear()
            _, kb = await _render_vault_panel(user_id, key_vault)
            await callback.answer(f"Saved {default_name}!")
            if callback.message is not None:
                await callback.message.answer(
                    f"✅ Generated &amp; encrypted <b>{html.escape(rec.name)}</b> "
                    f"(<code>{html.escape(rec.fingerprint)}</code>).\n"
                    f"Public Key:\n<pre>{html.escape(rec.public_key)}</pre>",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return

        if action == "gen":
            key_type = parts[2]
            await state.set_state(KeyVaultStates.waiting_gen_name)
            await state.update_data(gen_key_type=key_type)
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text=f"✨ Use Default ({key_type}-YYYYMMDD-HHMM)",
                                callback_data=f"kv:gendef:{key_type}",
                            )
                        ]
                    ]
                )
                await callback.message.answer(
                    f"Enter a short name for this new {key_type.upper()} key, or tap Default:",
                    reply_markup=kb,
                )
            return

        if action == "upload":
            await state.set_state(KeyVaultStates.waiting_upload_name)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter a short name for the key you want to upload:\n💡 Quick: /cancel"
                )
            return

        if action == "view":
            key_id = parts[2]
            rec = await key_vault.get_key(user_id, key_id)
            await callback.answer()
            kb = InlineKeyboardMarkup(
                inline_keyboard=[
                    [InlineKeyboardButton(text="🗑️ Delete Key", callback_data=f"kv:del:{rec.id}")],
                    [InlineKeyboardButton(text="⬅️ Back to Vault", callback_data="kv:list")],
                ]
            )
            if callback.message is not None:
                enc_label = (
                    "User Passphrase (PBKDF2 + AES-256-GCM)"
                    if rec.is_passphrase_protected
                    else "Master AES-256-GCM"
                )
                await callback.message.edit_text(
                    f"<b>SSH Key: {html.escape(rec.name)}</b>\n"
                    f"• Type: {html.escape(rec.key_type)}\n"
                    f"• Private Key: {enc_label if rec.has_private_key else 'None'}\n"
                    f"• Fingerprint: <code>{html.escape(rec.fingerprint)}</code>\n"
                    f"• Public Key (tap to copy):\n<pre>{html.escape(rec.public_key)}</pre>",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return

        if action == "del":
            key_id = parts[2]
            rec = await key_vault.get_key(user_id, key_id)
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Delete Key",
                                callback_data=f"kv:do_del:{key_id}",
                            ),
                            InlineKeyboardButton(
                                text="❌ Cancel",
                                callback_data=f"kv:view:{key_id}",
                            ),
                        ]
                    ]
                )
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Delete SSH Key</b>\n\n"
                    f"Permanently delete <code>{html.escape(rec.name)}</code> from Vault?",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return

        if action == "do_del":
            key_id = parts[2]
            await key_vault.delete_key(user_id, key_id)
            text, kb = await _render_vault_panel(user_id, key_vault)
            await callback.answer("Key deleted from vault.")
            if callback.message is not None:
                await callback.message.edit_text(text, parse_mode="HTML", reply_markup=kb)
    except (DomainError, PermissionError, ValueError) as exc:
        await callback.answer(str(exc), show_alert=True)


@router.message(KeyVaultStates.waiting_set_passphrase)
async def handle_set_passphrase(
    message: Message, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if message.from_user is None:
        return
    pp = (message.text or "").strip()
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete passphrase msg: %s", exc)
    await state.clear()
    try:
        await key_vault.set_passphrase(message.from_user.id, pp)
        text, kb = await _render_vault_panel(message.from_user.id, key_vault)
        await message.answer(
            "✅ Vault Passphrase set &amp; all keys re-encrypted!\n\n" + text,
            parse_mode="HTML",
            reply_markup=kb,
        )
    except Exception as exc:
        await message.answer(f"Failed to set passphrase: {exc}")


@router.message(KeyVaultStates.waiting_unlock_passphrase)
async def handle_unlock_passphrase(
    message: Message, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if message.from_user is None:
        return
    pp = (message.text or "").strip()
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete unlock msg: %s", exc)
    await state.clear()
    ok = await key_vault.unlock_vault(message.from_user.id, pp)
    if not ok:
        await message.answer("❌ Incorrect Vault Passphrase. Try /vault again.")
        return
    text, kb = await _render_vault_panel(message.from_user.id, key_vault)
    await message.answer("🔓 Vault unlocked!\n\n" + text, parse_mode="HTML", reply_markup=kb)


@router.message(KeyVaultStates.waiting_remove_passphrase)
async def handle_remove_passphrase(
    message: Message, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if message.from_user is None:
        return
    pp = (message.text or "").strip()
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete remove-pp msg: %s", exc)
    await state.clear()
    ok = await key_vault.remove_passphrase(message.from_user.id, pp)
    if not ok:
        await message.answer("❌ Incorrect current Vault Passphrase.")
        return
    text, kb = await _render_vault_panel(message.from_user.id, key_vault)
    await message.answer(
        "✅ Custom passphrase removed (keys re-encrypted to master vault).\n\n" + text,
        parse_mode="HTML",
        reply_markup=kb,
    )


@router.message(KeyVaultStates.waiting_gen_name)
async def handle_generate_vault_key(
    message: Message, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if message.from_user is None:
        return
    name = (message.text or "").strip()
    if not name or len(name) > 32:
        await message.answer("Name must be 1–32 characters. Try again:")
        return
    data = await state.get_data()
    await state.clear()
    try:
        rec = await key_vault.generate_and_store_key(
            message.from_user.id,
            message.from_user.username,
            name=name,
            key_type=data.get("gen_key_type", "ed25519"),
        )
        _, kb = await _render_vault_panel(message.from_user.id, key_vault)
        await message.answer(
            f"✅ Generated &amp; encrypted <b>{html.escape(rec.name)}</b> "
            f"(<code>{html.escape(rec.fingerprint)}</code>).\n"
            f"Public Key:\n<pre>{html.escape(rec.public_key)}</pre>",
            parse_mode="HTML",
            reply_markup=kb,
        )
    except Exception as exc:
        await message.answer(f"Failed to generate key: {exc}")


@router.message(KeyVaultStates.waiting_upload_name)
async def handle_upload_name(message: Message, state: FSMContext) -> None:
    name = (message.text or "").strip()
    if not name or len(name) > 32:
        await message.answer("Name must be 1–32 characters. Try again:")
        return
    await state.update_data(upload_key_name=name)
    await state.set_state(KeyVaultStates.waiting_upload_material)
    await message.answer(
        "Paste or upload your SSH Private Key (.pem/.key) or Public Key (.pub/.txt).\n"
        "Your message/file will be deleted immediately after encryption.\n💡 Quick: /cancel"
    )


@router.message(KeyVaultStates.waiting_upload_material)
async def handle_upload_material(
    message: Message, state: FSMContext, key_vault: SshKeyVaultService
) -> None:
    if message.from_user is None:
        return
    material = (message.text or "").strip()
    if message.document is not None and message.bot is not None:
        if (message.document.file_size or 0) > 65536:
            await message.answer("Key file too large (max 64 KB).")
            return
        buf = io.BytesIO()
        await message.bot.download(message.document, destination=buf)
        material = buf.getvalue().decode("utf-8", errors="ignore").strip()

    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete uploaded key message: %s", exc)

    data = await state.get_data()
    await state.clear()
    try:
        rec = await key_vault.upload_and_store_key(
            message.from_user.id,
            message.from_user.username,
            name=data["upload_key_name"],
            key_material=material,
        )
        _, kb = await _render_vault_panel(message.from_user.id, key_vault)
        await message.answer(
            f"✅ Saved <b>{html.escape(rec.name)}</b> ({html.escape(rec.key_type)}) to vault.",
            parse_mode="HTML",
            reply_markup=kb,
        )
    except Exception as exc:
        await message.answer(f"Failed to store key: {exc}")
