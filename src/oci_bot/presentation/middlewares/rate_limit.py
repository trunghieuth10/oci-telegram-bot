"""Per-user rate-limiting, ban enforcement, and maintenance mode middleware."""

from __future__ import annotations

import logging
import time
from typing import Any, Awaitable, Callable, Dict, FrozenSet, Optional

from aiogram import BaseMiddleware
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
    TelegramObject,
)

from oci_bot.domain.models import UserRole
from oci_bot.infrastructure.db.repository import SqliteRepository
from oci_bot.presentation.menu import REPLY_KEYBOARD_LABELS, get_bot_identity


class RuntimeState:
    """Mutable runtime flags controllable by administrators."""

    def __init__(self, repo: Optional[SqliteRepository] = None) -> None:
        self.repo: Optional[SqliteRepository] = repo
        self.maintenance_mode: bool = False
        self.auto_delete_user_messages: bool = False
        self.last_cmd_msg_id: Dict[tuple[int, int], int] = {}
        self.active_panel_msgs: Dict[tuple[int, int, str], int] = {}


async def send_single_panel(
    message: Message,
    runtime_state: Optional[RuntimeState],
    panel_key: str,
    text: str,
    **kwargs: Any,
) -> Message:
    """Send a panel message after deleting any previous instance of the same panel."""
    user = getattr(message, "from_user", None)
    chat = getattr(message, "chat", None)
    bot = getattr(message, "bot", None)
    if (
        runtime_state is not None
        and user is not None
        and chat is not None
        and bot is not None
    ):
        old_id = runtime_state.active_panel_msgs.pop((chat.id, user.id, panel_key), None)
        if old_id is None and runtime_state.repo is not None:
            try:
                old_id = await runtime_state.repo.get_panel_message(chat.id, user.id, panel_key)
            except Exception as exc:
                logging.getLogger(__name__).debug("Load old panel id skipped: %s", exc)
        if old_id is not None:
            try:
                await bot.delete_message(chat_id=chat.id, message_id=old_id)
            except Exception as exc:
                logging.getLogger(__name__).debug("Delete old panel skipped: %s", exc)
    sent = await message.answer(text, **kwargs)
    if runtime_state is not None and user is not None and chat is not None:
        runtime_state.active_panel_msgs[(chat.id, user.id, panel_key)] = sent.message_id
        if runtime_state.repo is not None:
            try:
                await runtime_state.repo.set_panel_message(
                    chat.id, user.id, panel_key, sent.message_id
                )
            except Exception as exc:
                logging.getLogger(__name__).debug("Save panel id skipped: %s", exc)
    return sent


class RateLimitMiddleware(BaseMiddleware):
    """Throttle updates, enforce bans, and gate maintenance mode per Telegram user."""

    def __init__(
        self,
        cooldown_seconds: float = 1.0,
        repo: Optional[SqliteRepository] = None,
        admin_ids: FrozenSet[int] = frozenset(),
        runtime_state: Optional[RuntimeState] = None,
        dynamic_config: Any = None,
    ) -> None:
        self._cooldown = cooldown_seconds
        self._repo = repo
        self._admin_ids = admin_ids
        self._runtime_state = runtime_state or RuntimeState()
        self._dynamic_config = dynamic_config
        self._last_seen: Dict[int, float] = {}

    async def __call__(
        self,
        handler: Callable[[TelegramObject, Dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: Dict[str, Any],
    ) -> Any:
        user = getattr(event, "from_user", None) or data.get("event_from_user")
        if user is not None:
            if isinstance(event, Message) and event.text and (
                event.text.strip().startswith('/') or event.text.strip() in REPLY_KEYBOARD_LABELS
            ):
                self._runtime_state.last_cmd_msg_id[(event.chat.id, user.id)] = event.message_id
            is_superadmin = user.id in self._admin_ids
            db_user = await self._repo.get_user(user.id) if self._repo is not None else None
            is_staff = is_superadmin or (
                db_user is not None
                and not db_user.is_banned
                and (db_user.is_admin or db_user.role in (UserRole.ADMIN, UserRole.MODERATOR))
            )

            if not is_superadmin and db_user is not None and db_user.is_banned:
                raw_state = data.get("raw_state")
                is_unban_cb = (
                    isinstance(event, CallbackQuery)
                    and event.data is not None
                    and event.data.startswith("unban:")
                )
                is_unban_cmd = (
                    isinstance(event, Message)
                    and event.text is not None
                    and (
                        event.text.strip().startswith("/unban_request")
                        or event.text.strip() == "🙏 Unban Request"
                    )
                )
                is_unban_msg = (
                    isinstance(event, Message)
                    and raw_state == "AdminStates:waiting_unban_reason"
                    and not (
                        event.text
                        and event.text.strip().startswith("/")
                        and event.text.strip().lower() != "/cancel"
                    )
                )
                if is_unban_cb or is_unban_cmd or is_unban_msg:
                    return await handler(event, data)

                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="🙏 Request Unban", callback_data="unban:ask")]
                    ]
                )
                text = (
                    "⛔ You are not allowed to use commands while your account is suspended.\n\n"
                    "Tap below or use /unban_request to submit an unban request with your reason:"
                )
                if isinstance(event, Message):
                    await event.answer(text, reply_markup=kb)
                elif isinstance(event, CallbackQuery):
                    await event.answer("⛔ Account suspended.", show_alert=True)
                    if event.message is not None:
                        await event.message.answer(text, reply_markup=kb)
                return None

            if not is_staff and self._runtime_state.maintenance_mode:
                if isinstance(event, Message):
                    await event.answer(
                        f"🚧 {get_bot_identity(self._dynamic_config)[0]} is currently "
                        "under maintenance. Please try again later."
                    )
                elif isinstance(event, CallbackQuery):
                    await event.answer("Bot is under maintenance.", show_alert=True)
                return None

            now = time.monotonic()
            previous = self._last_seen.get(user.id, 0.0)
            if now - previous < self._cooldown:
                if isinstance(event, Message):
                    await event.answer("Please slow down a moment before sending another command.")
                return None
            self._last_seen[user.id] = now
        try:
            return await handler(event, data)
        finally:
            if (
                self._runtime_state.auto_delete_user_messages
                and isinstance(event, Message)
                and getattr(getattr(event, "chat", None), "type", None) == "private"
            ):
                try:
                    await event.delete()
                except Exception as exc:
                    logging.getLogger(__name__).debug("Auto-delete user msg skipped: %s", exc)
