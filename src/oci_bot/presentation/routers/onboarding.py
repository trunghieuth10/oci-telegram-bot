"""Onboarding, @userinfobot-style Telegram user profile, and OCI setup guide."""

from __future__ import annotations

import html
import logging

from aiogram import F, Router
from aiogram.filters import Command, StateFilter
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from oci_bot import __version__
from oci_bot.application.services import AccountService
from oci_bot.domain.models import UserRole
from oci_bot.presentation.menu import build_reply_keyboard, get_bot_identity, sync_user_menu
from oci_bot.presentation.middlewares.rate_limit import RuntimeState, send_single_panel

router = Router(name="onboarding")


@router.message(Command("start"))
async def handle_start(
    message: Message,
    account_service: AccountService,
    dynamic_config: object | None = None,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Register the Telegram user tenant, show copyable user info, and introduce the bot."""
    if message.from_user is None:
        return
    tg_user = message.from_user
    user = await account_service.ensure_user(tg_user.id, tg_user.username)
    if message.bot is not None:
        eff_role = UserRole.ADMIN if user.is_admin else user.role
        await sync_user_menu(message.bot, tg_user.id, eff_role)
        if message.chat.type == "private":
            chat_id = message.chat.id
            cur_id = message.message_id
            for start_id in range(cur_id, max(0, cur_id - 200), -100):
                batch = list(range(start_id, max(0, start_id - 100), -1))
                if not batch:
                    continue
                try:
                    await message.bot.delete_messages(chat_id=chat_id, message_ids=batch)
                except Exception as exc:
                    logging.getLogger(__name__).debug("Start bulk delete skipped: %s", exc)
            if runtime_state is not None:
                stale_keys = [
                    k for k in runtime_state.active_panel_msgs
                    if k[0] == chat_id and k[1] == tg_user.id
                ]
                for k in stale_keys:
                    runtime_state.active_panel_msgs.pop(k, None)
                runtime_state.last_cmd_msg_id.pop((chat_id, tg_user.id), None)
    accounts = await account_service.list_accounts(tg_user.id)

    first_name = html.escape(tg_user.first_name or "N/A")
    last_name = html.escape(tg_user.last_name) if tg_user.last_name else None
    username_display = f"@{html.escape(tg_user.username)}" if tg_user.username else "N/A"
    lang_display = html.escape(tg_user.language_code or "N/A")
    is_premium = "Yes" if getattr(tg_user, "is_premium", False) else "No"
    ent = await account_service.get_entitlements(tg_user.id)
    role_display = (
        f"Admin ({ent.plan_name})"
        if (user.is_admin or user.role == UserRole.ADMIN)
        else (
            f"Moderator ({ent.plan_name})"
            if user.role == UserRole.MODERATOR
            else f"Plan: {ent.plan_name}"
        )
    )

    user_lines = [
        f"• Id: <code>{tg_user.id}</code>",
        f"• First: <code>{first_name}</code>",
    ]
    if last_name:
        user_lines.append(f"• Last: <code>{last_name}</code>")
    user_lines.extend(
        [
            f"• Username: {username_display}",
            f"• Lang: <code>{lang_display}</code>",
            f"• Premium: {is_premium}",
            f"• Role: {role_display}",
            f"• OCI Profiles: {len(accounts)} / {ent.max_accounts}",
            f"• Max Concurrent Hunts: {ent.max_concurrent_jobs}",
        ]
    )

    bot_name, bot_desc, _bot_short = get_bot_identity(dynamic_config)
    await send_single_panel(
        message,
        runtime_state,
        "start",
        f"<b>{html.escape(bot_name)} v{__version__}</b>\n"
        f"{html.escape(bot_desc)}\n\n"
        "<b>Your Telegram User Info</b> (tap ID to copy):\n"
        + "\n".join(user_lines)
        + "\n\n<b>Commands:</b>\n"
        "/register - Oracle Cloud signup &amp; API key guide\n"
        "/connect - Link an OCI account (.pem or config)\n"
        "/accounts - Switch or disconnect OCI profiles\n"
        "/instances - Manage VMs, uptime, performance &amp; SSH\n"
        "/hunt - Launch Always Free instance sniper\n"
        "/tasks - Manage sniper jobs, logs &amp; intervals\n"
        "/vault - Encrypted SSH Key Vault (PRO/VIP)\n"
        "/upgrade - View plans &amp; request PRO/VIP unlock\n"
        "/cancel - Cancel current input step\n"
        "/help - Show all available commands"
        + (
            "\n\n<b>👑 Admin Commands:</b>\n"
            "/admin - Full admin panel, backups, config &amp; OCI Console\n"
            "/status - Host server status &amp; resources\n"
            "/log - Host server application logs\n"
            "/grant - Grant PRO/VIP tier to user\n"
            "/ban / /unban - Suspend or restore user\n"
            "/broadcast - Broadcast announcement"
            if (user.is_admin or user.role == UserRole.ADMIN)
            else (
                "\n\n<b>🛡️ Moderator Commands:</b>\n"
                "/admin - Moderator panel (users &amp; broadcast)\n"
                "/status - Host server status &amp; resources\n"
                "/log - Host server application logs\n"
                "/grant - Grant PRO/VIP tier to user\n"
                "/ban / /unban - Suspend or restore user\n"
                "/broadcast - Broadcast announcement"
                if user.role == UserRole.MODERATOR
                else ""
            )
        ),
        parse_mode="HTML",
        reply_markup=build_reply_keyboard(
            UserRole.ADMIN if (user.is_admin or user.role == UserRole.ADMIN) else user.role,
            dynamic_config,
            is_banned=user.is_banned,
        ),
    )


@router.message(Command("register"))
@router.message(F.text == "📖 Register")
async def handle_register(message: Message, runtime_state: RuntimeState | None = None) -> None:
    """Provide step-by-step guidance to create an Oracle Cloud Free Tier account."""
    await send_single_panel(
        message,
        runtime_state,
        "register",
        "Oracle Cloud Signup & API Key Guide:\n\n"
        "1. Visit https://www.oracle.com/cloud/free/ and complete registration "
        "(Oracle requires human CAPTCHA, phone, and card verification).\n"
        "2. Sign in to the OCI Console, open Profile (top-right) -> My Profile.\n"
        "3. Under Resources -> API Keys -> Add API Key -> Generate API Key Pair.\n"
        "4. Download the private key (.pem) and copy the Configuration File Preview "
        "(user, fingerprint, tenancy, region).\n"
        "5. Run /connect here to securely link your account. Your .pem message "
        "will be deleted from chat immediately after encryption.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")]]
        ),
    )


@router.callback_query(F.data == "msg:close")
async def handle_close_message(
    callback: CallbackQuery, runtime_state: RuntimeState | None = None
) -> None:
    """Delete bot panel message and the originating user command message when tapped."""
    await callback.answer("Closed.")
    if callback.message is not None:
        reply_to = getattr(callback.message, "reply_to_message", None)
        chat_id = callback.message.chat.id
        bot_msg_id = callback.message.message_id
        try:
            await callback.message.delete()
        except Exception as exc:
            logging.getLogger(__name__).debug("Close msg skipped: %s", exc)
        if reply_to is not None:
            try:
                await reply_to.delete()
            except Exception as exc:
                logging.getLogger(__name__).debug("Close reply_to skipped: %s", exc)
        elif (
            runtime_state is not None
            and callback.from_user is not None
            and callback.bot is not None
        ):
            cmd_id = runtime_state.last_cmd_msg_id.pop((chat_id, callback.from_user.id), None)
            if cmd_id is not None and cmd_id < bot_msg_id:
                try:
                    await callback.bot.delete_message(chat_id=chat_id, message_id=cmd_id)
                except Exception as exc:
                    logging.getLogger(__name__).debug("Close user cmd skipped: %s", exc)


fallback_router = Router(name="fallback")


@fallback_router.message(StateFilter(None))
async def delete_stray_user_message(message: Message) -> None:
    """Delete non-command or unrecognized stray messages when not in an FSM step."""
    if message.chat.type != "private":
        return
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).debug("Stray message delete skipped: %s", exc)
