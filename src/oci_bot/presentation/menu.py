"""Role-based Telegram command menu synchronization (managed 100% in code)."""

from __future__ import annotations

import logging
from typing import Any, List, Set, Tuple, Union

from aiogram import Bot
from aiogram.types import (
    BotCommand,
    BotCommandScopeAllPrivateChats,
    BotCommandScopeChat,
    BotCommandScopeDefault,
    KeyboardButton,
    MenuButtonCommands,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
)

from oci_bot.domain.models import UserRole

logger = logging.getLogger(__name__)

USER_COMMAND_PAIRS = [
    ("start", "Show Telegram profile & bot overview"),
    ("register", "Oracle Cloud signup & API key guide"),
    ("connect", "Link an OCI account (.pem or config)"),
    ("accounts", "Switch or disconnect OCI profiles"),
    ("instances", "Manage VMs, uptime, performance & SSH"),
    ("hunt", "Launch Always Free instance sniper"),
    ("tasks", "Manage sniper jobs, logs & intervals"),
    ("analytics", "View sniper success statistics"),
    ("vault", "Encrypted SSH Key Vault (PRO/VIP)"),
    ("upgrade", "View plans & request PRO/VIP unlock"),
    ("cancel", "Cancel current input step"),
    ("help", "Show all available commands"),
]

MODERATOR_COMMAND_PAIRS = [
    ("admin", "[Mod] User management & stats"),
    ("status", "[Mod] Host server CPU, RAM, disk & uptime"),
    ("log", "[Mod] Host server application logs"),
    ("grant", "[Mod] Grant PRO/VIP tier to user"),
    ("ban", "[Mod] Ban or unban a user"),
    ("broadcast", "[Mod] Send announcement to all users"),
]

ADMIN_COMMAND_PAIRS = [
    ("admin", "[Admin] System panel, backups & settings"),
    ("status", "[Admin] Host server CPU, RAM, disk & uptime"),
    ("log", "[Admin] Host server application logs"),
    ("grant", "[Admin] Grant PRO/VIP tier to user"),
    ("ban", "[Admin] Ban or unban a user"),
    ("broadcast", "[Admin] Send announcement to all users"),
]


BANNED_COMMAND_PAIRS = [
    ("unban_request", "Submit an unban request with reason"),
]


def commands_for_role(role: UserRole) -> List[BotCommand]:
    """Build the BotCommand list appropriate for USER, MODERATOR, or ADMIN."""
    pairs = list(USER_COMMAND_PAIRS)
    if role == UserRole.ADMIN:
        pairs.extend(ADMIN_COMMAND_PAIRS)
    elif role == UserRole.MODERATOR:
        pairs.extend(MODERATOR_COMMAND_PAIRS)
    return [BotCommand(command=c, description=d) for c, d in pairs]


async def sync_default_menu(bot: Bot) -> None:
    """Set default + all-private-chats menus and ensure the Commands button is visible."""
    user_cmds = commands_for_role(UserRole.USER)
    for scope in (BotCommandScopeDefault(), BotCommandScopeAllPrivateChats()):
        try:
            await bot.set_my_commands(user_cmds, scope=scope)
        except Exception as exc:
            logger.warning("Could not set menu for scope %s: %s", type(scope).__name__, exc)
    try:
        await bot.set_chat_menu_button(menu_button=MenuButtonCommands())
    except Exception as exc:
        logger.warning("Could not set MenuButtonCommands: %s", exc)


async def sync_user_menu(bot: Bot, user_id: int, role: UserRole) -> None:
    """Explicitly apply a user's per-chat Telegram command menu according to their role."""
    try:
        await bot.set_my_commands(
            commands_for_role(role),
            scope=BotCommandScopeChat(chat_id=user_id),
        )
    except Exception as exc:
        logger.warning("Could not sync menu for user %s (%s): %s", user_id, role.value, exc)


async def sync_banned_menu(bot: Bot, user_id: int) -> None:
    """Restrict a banned user's Telegram menu to only /unban_request."""
    try:
        await bot.set_my_commands(
            [BotCommand(command=c, description=d) for c, d in BANNED_COMMAND_PAIRS],
            scope=BotCommandScopeChat(chat_id=user_id),
        )
    except Exception as exc:
        logger.warning("Could not set banned menu for user %s: %s", user_id, exc)


# (key, button_label, command, min_role)
REPLY_KEYBOARD_CATALOG: List[Tuple[str, str, str, UserRole]] = [
    ("connect", "🔗 Connect", "connect", UserRole.USER),
    ("accounts", "👤 Accounts", "accounts", UserRole.USER),
    ("instances", "🖥 Instances", "instances", UserRole.USER),
    ("hunt", "🚀 Hunt VM", "hunt", UserRole.USER),
    ("tasks", "📋 Tasks", "tasks", UserRole.USER),
    ("analytics", "📈 Analytics", "analytics", UserRole.USER),
    ("vault", "🔐 Vault", "vault", UserRole.USER),
    ("upgrade", "💎 Upgrade", "upgrade", UserRole.USER),
    ("register", "📖 Register", "register", UserRole.USER),
    ("help", "❓ Help", "help", UserRole.USER),
    ("status", "📊 Status", "status", UserRole.MODERATOR),
    ("log", "📜 Logs", "log", UserRole.MODERATOR),
    ("admin", "⚙️ Admin", "admin", UserRole.MODERATOR),
]

REPLY_KEYBOARD_LABELS: Set[str] = {label for _, label, _, _ in REPLY_KEYBOARD_CATALOG} | {
    "🙏 Unban Request"
}
REPLY_KEYBOARD_VALID_KEYS: Set[str] = {key for key, _, _, _ in REPLY_KEYBOARD_CATALOG}


def get_enabled_reply_keys(dynamic_config: Any = None) -> Set[str]:
    """Return the set of enabled reply keyboard button keys from DynamicConfigService."""
    raw = (
        dynamic_config.get("reply_keyboard_buttons", "ALL")
        if dynamic_config is not None and hasattr(dynamic_config, "get")
        else "ALL"
    )
    norm = (raw or "ALL").strip()
    if norm.upper() == "NONE":
        return set()
    if norm.upper() == "ALL" or not norm:
        return set(REPLY_KEYBOARD_VALID_KEYS)
    return {
        x.strip().lower()
        for x in norm.split(",")
        if x.strip().lower() in REPLY_KEYBOARD_VALID_KEYS
    }


def build_reply_keyboard(
    role: UserRole,
    dynamic_config: Any = None,
    *,
    is_banned: bool = False,
) -> Union[ReplyKeyboardMarkup, ReplyKeyboardRemove]:
    """Build a persistent role-based Telegram ReplyKeyboardMarkup below the input box."""
    if is_banned:
        return ReplyKeyboardMarkup(
            keyboard=[[KeyboardButton(text="🙏 Unban Request")]],
            resize_keyboard=True,
            is_persistent=True,
        )

    enabled_flag = (
        dynamic_config.get("reply_keyboard_enabled", "1")
        if dynamic_config is not None and hasattr(dynamic_config, "get")
        else "1"
    )
    if str(enabled_flag).strip() != "1":
        return ReplyKeyboardRemove()

    enabled_keys = get_enabled_reply_keys(dynamic_config)
    if not enabled_keys:
        return ReplyKeyboardRemove()

    allowed_roles: Set[UserRole]
    if role == UserRole.ADMIN:
        allowed_roles = {UserRole.USER, UserRole.MODERATOR, UserRole.ADMIN}
    elif role == UserRole.MODERATOR:
        allowed_roles = {UserRole.USER, UserRole.MODERATOR}
    else:
        allowed_roles = {UserRole.USER}

    buttons: List[KeyboardButton] = [
        KeyboardButton(text=label)
        for key, label, _cmd, min_role in REPLY_KEYBOARD_CATALOG
        if key in enabled_keys and min_role in allowed_roles
    ]
    if not buttons:
        return ReplyKeyboardRemove()

    rows = [buttons[i : i + 3] for i in range(0, len(buttons), 3)]
    return ReplyKeyboardMarkup(
        keyboard=rows,
        resize_keyboard=True,
        is_persistent=True,
        one_time_keyboard=False,
    )


DEFAULT_BOT_NAME = "TeleOCI Bot"
DEFAULT_BOT_DESCRIPTION = (
    "Multi-Tenant Oracle Cloud Manager & Instance Sniper. "
    "Manage your own OCI accounts (AES-256-GCM encrypted), control compute instances "
    "and VNICs, and hunt Always Free instances concurrently."
)
DEFAULT_BOT_SHORT_DESCRIPTION = "Multi-Tenant Oracle Cloud Manager & Instance Sniper"


def get_bot_identity(dynamic_config: Any = None) -> Tuple[str, str, str]:
    """Return (bot_name, bot_description, bot_short_description) from dynamic_config or defaults."""
    if dynamic_config is None or not hasattr(dynamic_config, "get"):
        return DEFAULT_BOT_NAME, DEFAULT_BOT_DESCRIPTION, DEFAULT_BOT_SHORT_DESCRIPTION
    name = (dynamic_config.get("bot_name", "") or "").strip() or DEFAULT_BOT_NAME
    desc = (dynamic_config.get("bot_description", "") or "").strip() or DEFAULT_BOT_DESCRIPTION
    short = (
        (dynamic_config.get("bot_short_description", "") or "").strip()
        or DEFAULT_BOT_SHORT_DESCRIPTION
    )
    return name, desc, short
