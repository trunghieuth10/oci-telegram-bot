"""Interactive FSM wizard and handlers for multi-account OCI management."""

from __future__ import annotations

import html
import io
import logging

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

from oci_bot.application.services import AccountService
from oci_bot.domain.models import DomainError, parse_oci_config_block
from oci_bot.infrastructure.oci.client import OciError
from oci_bot.presentation.keyboards.inline import build_accounts_keyboard
from oci_bot.presentation.middlewares.rate_limit import RuntimeState, send_single_panel

router = Router(name="accounts")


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


class ConnectAccountStates(StatesGroup):
    """Finite state machine steps for linking an OCI account."""

    waiting_profile_name = State()
    waiting_tenancy_ocid = State()
    waiting_user_ocid = State()
    waiting_fingerprint = State()
    waiting_region = State()
    waiting_private_key = State()
    waiting_vcn_spec = State()


@router.message(Command("connect"))
@router.message(F.text == "🔗 Connect")
async def start_connect(
    message: Message, state: FSMContext, runtime_state: RuntimeState | None = None
) -> None:
    """Begin the interactive OCI account onboarding wizard."""
    await state.set_state(ConnectAccountStates.waiting_profile_name)
    sent = await send_single_panel(
        message,
        runtime_state,
        "connect",
        "Enter a short profile name (e.g., sg-free-1), OR paste your entire OCI "
        "Configuration File Preview block directly.\n"
        "Send /cancel at any time to abort."
    )
    await _track_wiz(state, message.message_id, sent.message_id)


@router.message(Command("cancel"))
async def cancel_wizard(message: Message, state: FSMContext) -> None:
    """Abort any active FSM flow."""
    await state.clear()
    await message.answer("Operation cancelled.")


async def _extract_text_or_doc(message: Message) -> str:
    if (
        message.document is not None
        and message.bot is not None
        and (message.document.file_size or 0) <= 32768
    ):
        buf = io.BytesIO()
        await message.bot.download(message.document, destination=buf)
        return buf.getvalue().decode("utf-8", errors="ignore").strip()
    return (message.text or "").strip()


@router.message(ConnectAccountStates.waiting_profile_name)
async def receive_profile_name(message: Message, state: FSMContext) -> None:
    text = await _extract_text_or_doc(message)
    parsed = parse_oci_config_block(text)
    if parsed is not None:
        try:
            await message.delete()
        except Exception as exc:
            logging.getLogger(__name__).warning("Could not delete config message: %s", exc)
        profile = parsed.pop("profile_name", f"oci-{parsed['region']}")[:32]
        await state.update_data(profile_name=profile, **parsed)
        await state.set_state(ConnectAccountStates.waiting_private_key)
        sent = await message.answer(
            f"Parsed OCI config for profile '{profile}' ({parsed['region']}).\n"
            "Now paste your RSA Private Key PEM content OR upload your .pem file.\n"
            "Your message/file will be deleted from chat immediately after encryption.\n"
                "💡 Quick: /cancel"
        )
        await _track_wiz(state, sent.message_id)
        return

    if not text or len(text) > 32:
        await message.answer("Profile name must be 1–32 characters. Try again:")
        return
    await _track_wiz(state, message.message_id)
    await state.update_data(profile_name=text)
    await state.set_state(ConnectAccountStates.waiting_tenancy_ocid)
    sent = await message.answer(
        "Paste your entire OCI Configuration File Preview block (user, fingerprint, tenancy, "
        "region) OR enter just your Tenancy OCID (starts with ocid1.tenancy...):\n💡 Quick: /cancel"
    )
    await _track_wiz(state, sent.message_id)


@router.message(ConnectAccountStates.waiting_tenancy_ocid)
async def receive_tenancy(message: Message, state: FSMContext) -> None:
    text = await _extract_text_or_doc(message)
    parsed = parse_oci_config_block(text)
    if parsed is not None:
        try:
            await message.delete()
        except Exception as exc:
            logging.getLogger(__name__).warning("Could not delete config message: %s", exc)
        parsed.pop("profile_name", None)
        await state.update_data(**parsed)
        await state.set_state(ConnectAccountStates.waiting_private_key)
        sent = await message.answer(
            f"Parsed OCI config ({parsed['region']}).\n"
            "Now paste your RSA Private Key PEM content OR upload your .pem file.\n"
            "Your message/file will be deleted from chat immediately after encryption.\n"
                "💡 Quick: /cancel"
        )
        await _track_wiz(state, sent.message_id)
        return

    if not text.startswith("ocid1.tenancy."):
        await message.answer("Invalid Tenancy OCID format. Must start with 'ocid1.tenancy.'.")
        return
    await state.update_data(tenancy_ocid=text)
    await state.set_state(ConnectAccountStates.waiting_user_ocid)
    await message.answer("Enter your User OCID (starts with ocid1.user...):\n💡 Quick: /cancel")


@router.message(ConnectAccountStates.waiting_user_ocid)
async def receive_user_ocid(message: Message, state: FSMContext) -> None:
    text = (message.text or "").strip()
    if not text.startswith("ocid1.user."):
        await message.answer("Invalid User OCID format. Must start with 'ocid1.user.'.")
        return
    await state.update_data(user_ocid=text)
    await state.set_state(ConnectAccountStates.waiting_fingerprint)
    await message.answer("Enter your API Key Fingerprint (e.g., aa:bb:cc:...):\n💡 Quick: /cancel")


@router.message(ConnectAccountStates.waiting_fingerprint)
async def receive_fingerprint(message: Message, state: FSMContext) -> None:
    text = (message.text or "").strip()
    if ":" not in text or len(text) < 20:
        await message.answer("Invalid fingerprint format. Try again:")
        return
    await state.update_data(fingerprint=text)
    await state.set_state(ConnectAccountStates.waiting_region)
    await message.answer(
        "Enter your Home Region identifier (e.g., ap-singapore-1):\n"
        "💡 Quick: /cancel"
    )


@router.message(ConnectAccountStates.waiting_region)
async def receive_region(message: Message, state: FSMContext) -> None:
    text = (message.text or "").strip()
    if "-" not in text or len(text) < 6:
        await message.answer("Invalid region identifier. Example: ap-singapore-1")
        return
    await state.update_data(region=text)
    await state.set_state(ConnectAccountStates.waiting_private_key)
    await message.answer(
        "Paste your RSA Private Key PEM content OR upload your .pem file now.\n"
        "Your message/file will be deleted from chat immediately after encryption.\n"
            "💡 Quick: /cancel"
    )


@router.message(ConnectAccountStates.waiting_private_key)
async def receive_private_key(
    message: Message, state: FSMContext, account_service: AccountService
) -> None:
    if message.from_user is None:
        return

    pem_text = (message.text or "").strip()
    if message.document is not None and message.bot is not None:
        file_size = message.document.file_size or 0
        file_name = (message.document.file_name or "").lower()
        if file_size > 65536:
            await message.answer("Key file is too large (max 64 KB). Upload a valid .pem file:")
            return
        if file_name and not file_name.endswith((".pem", ".key", ".txt")):
            await message.answer("Unsupported file type. Please upload a .pem or .key file:")
            return
        buf = io.BytesIO()
        await message.bot.download(message.document, destination=buf)
        pem_text = buf.getvalue().decode("utf-8", errors="ignore").strip()

    # Best-effort immediate deletion of secret key material from Telegram chat
    try:
        await message.delete()
    except Exception as exc:
        logging.getLogger(__name__).warning("Could not delete key message: %s", exc)

    if "PRIVATE KEY-----" not in pem_text:
        await message.answer("Invalid PEM private key. Please paste the full PEM block:")
        return

    data = await state.get_data()
    await state.clear()
    await _clean_wiz(message, data.get("wizard_msg_ids", []))

    wait_msg = await message.answer("⏳ Verifying OCI credentials, please wait...")
    try:
        account, oci_user = await account_service.connect_account(
            message.from_user.id,
            message.from_user.username,
            profile_name=data["profile_name"],
            tenancy_ocid=data["tenancy_ocid"],
            user_ocid=data["user_ocid"],
            fingerprint=data["fingerprint"],
            region=data["region"],
            private_key_pem=pem_text,
        )
        await wait_msg.edit_text(
            f"✅ Connected OCI profile '{account.profile_name}' (OCI user: {oci_user}).\n"
            f"Region: {account.region} | Active: {account.is_active}"
        )
    except (DomainError, OciError) as exc:
        await wait_msg.edit_text(f"❌ Failed to connect OCI account: {exc}")


@router.message(Command("accounts"))
@router.message(F.text == "👤 Accounts")
async def list_accounts(
    message: Message,
    account_service: AccountService,
    runtime_state: RuntimeState | None = None,
) -> None:
    """Display all OCI profiles linked by the calling Telegram user."""
    if message.from_user is None:
        return
    accounts = await account_service.list_accounts(message.from_user.id)
    if not accounts:
        await message.answer("No OCI profiles linked yet. Use /connect to add one.")
        return
    await send_single_panel(
        message,
        runtime_state,
        "accounts",
        "Your OCI Profiles (tap to switch active or disconnect):",
        reply_markup=build_accounts_keyboard(accounts),
    )


@router.callback_query(F.data.startswith("acc:"))
async def handle_account_callback(
    callback: CallbackQuery, state: FSMContext, account_service: AccountService
) -> None:
    """Handle profile switching and deletion callbacks."""
    if callback.from_user is None or callback.data is None:
        return
    parts = callback.data.split(":", maxsplit=2)
    if len(parts) != 3:
        await callback.answer("Invalid action.", show_alert=True)
        return

    action, account_id = parts[1], parts[2]
    try:
        if action == "use":
            await account_service.switch_active_account(callback.from_user.id, account_id)
            await callback.answer("Switched active OCI profile.")
        elif action == "del":
            accounts = await account_service.list_accounts(callback.from_user.id)
            target = next((a for a in accounts if a.id == account_id), None)
            label = target.profile_name if target else account_id
            await callback.answer()
            if callback.message is not None:
                kb = InlineKeyboardMarkup(
                    inline_keyboard=[
                        [
                            InlineKeyboardButton(
                                text="✅ Confirm Disconnect",
                                callback_data=f"acc:do_del:{account_id}",
                            ),
                            InlineKeyboardButton(text="❌ Cancel", callback_data="acc:list:0"),
                        ]
                    ]
                )
                await callback.message.edit_text(
                    f"⚠️ <b>Confirm Disconnect Profile</b>\n\n"
                    f"Disconnect OCI profile <code>{html.escape(label)}</code>?",
                    parse_mode="HTML",
                    reply_markup=kb,
                )
            return
        elif action == "do_del":
            await account_service.disconnect_account(callback.from_user.id, account_id)
            await callback.answer("Disconnected OCI profile.")
        elif action == "comp":
            await callback.answer("⏳ Fetching compartments...")
            comps = await account_service.list_compartments(callback.from_user.id, account_id)
            accounts = await account_service.list_accounts(callback.from_user.id)
            acc = next((a for a in accounts if a.id == account_id), None)
            active_comp = (acc.compartment_ocid if acc else None) or (
                acc.tenancy_ocid if acc else ""
            )
            await state.update_data(comp_list=[c.compartment_id for c in comps])
            rows: list[list[InlineKeyboardButton]] = []
            for idx, c in enumerate(comps[:12]):
                mark = "✅ " if c.compartment_id == active_comp else "📁 "
                rows.append(
                    [
                        InlineKeyboardButton(
                            text=f"{mark}{c.name[:35]}",
                            callback_data=f"acc:setcomp:{account_id}:{idx}",
                        )
                    ]
                )
            rows.append(
                [
                    InlineKeyboardButton(
                        text="🌐 Manage VCNs", callback_data=f"acc:vcns:{account_id}"
                    )
                ]
            )
            rows.append(
                [InlineKeyboardButton(text="⬅️ Back to Accounts", callback_data="acc:list:0")]
            )
            if callback.message is not None:
                await callback.message.edit_text(
                    f"<b>📁 Compartments "
                    f"({html.escape(acc.profile_name if acc else account_id)})</b>\n"
                    "Tap a compartment to set it active for VMs, Subnets & Hunts:",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
                )
            return
        elif action == "setcomp":
            # callback_data = acc:setcomp:<acc_id>:<idx> -> parts[2] = "<acc_id>:<idx>"
            sub = account_id.split(":", maxsplit=1)
            acc_id, idx = sub[0], int(sub[1])
            data = await state.get_data()
            comp_ids = data.get("comp_list") or []
            if idx < 0 or idx >= len(comp_ids):
                await callback.answer("Please reopen Compartments.", show_alert=True)
                return
            await account_service.set_active_compartment(
                callback.from_user.id, acc_id, comp_ids[idx]
            )
            await callback.answer("✅ Active compartment updated!")
            accounts = await account_service.list_accounts(callback.from_user.id)
            if callback.message is not None:
                await callback.message.edit_text(
                    f"Your OCI Profiles ({len(accounts)} total — tap to switch or disconnect):",
                    reply_markup=build_accounts_keyboard(accounts),
                )
            return
        elif action == "vcns":
            await callback.answer("⏳ Fetching VCNs...")
            vcns = await account_service.list_vcns(callback.from_user.id, account_id)
            lines = [f"<b>🌐 Virtual Cloud Networks ({len(vcns)})</b>\n"]
            rows = [
                [
                    InlineKeyboardButton(
                        text="➕ Create VCN (with Public Subnet)",
                        callback_data=f"acc:newvcn:{account_id}",
                    )
                ]
            ]
            if not vcns:
                lines.append("<i>No VCNs found in the active compartment.</i>")
            for v in vcns[:12]:
                lines.append(
                    f"• <b>{html.escape(v.display_name)}</b> "
                    f"({html.escape(v.cidr_block)}) · {v.lifecycle_state}"
                )
                rows.append(
                    [
                        InlineKeyboardButton(
                            text=f"🗑️ Delete {v.display_name[:28]}",
                            callback_data=f"acc:delvcn:{account_id}:{v.vcn_id[-16:]}",
                        )
                    ]
                )
            rows.append(
                [InlineKeyboardButton(text="⬅️ Back", callback_data=f"acc:comp:{account_id}")]
            )
            if callback.message is not None:
                await callback.message.edit_text(
                    "\n".join(lines),
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
                )
            return
        elif action == "newvcn":
            await state.update_data(new_vcn_acc_id=account_id)
            await state.set_state(ConnectAccountStates.waiting_vcn_spec)
            await callback.answer()
            if callback.message is not None:
                await callback.message.answer(
                    "Enter <code>VCN_NAME CIDR_BLOCK</code> (e.g., "
                    "<code>my-vcn 10.1.0.0/16</code>),\n"
                    "or send <code>/empty</code> for default "
                    "<code>teleoci-vcn 10.0.0.0/16</code> (or <code>/cancel</code>):",
                    parse_mode="HTML",
                )
            return
        elif action == "delvcn":
            sub = account_id.split(":", maxsplit=1)
            acc_id, vcn_short = sub[0], sub[1]
            await callback.answer()
            if callback.message is not None:
                await callback.message.edit_text(
                    "⚠️ <b>Confirm Delete VCN</b>\n\n"
                    "Only empty VCNs (no subnets/gateways) can be deleted.",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="✅ Confirm Delete VCN",
                                    callback_data=f"acc:dodelvcn:{acc_id}:{vcn_short}",
                                ),
                                InlineKeyboardButton(
                                    text="❌ Cancel", callback_data=f"acc:vcns:{acc_id}"
                                ),
                            ]
                        ]
                    ),
                )
            return
        elif action == "dodelvcn":
            sub = account_id.split(":", maxsplit=1)
            acc_id, vcn_short = sub[0], sub[1]
            vcns = await account_service.list_vcns(callback.from_user.id, acc_id)
            target_vcn = next((v for v in vcns if v.vcn_id.endswith(vcn_short)), None)
            if target_vcn is None:
                await callback.answer("VCN not found.", show_alert=True)
                return
            await account_service.delete_vcn(callback.from_user.id, acc_id, target_vcn.vcn_id)
            await callback.answer("VCN deleted.", show_alert=True)
            if callback.message is not None:
                await callback.message.edit_text(
                    f"✅ Deleted VCN <code>{html.escape(target_vcn.display_name)}</code>.",
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="⬅️ Back to VCNs", callback_data=f"acc:vcns:{acc_id}"
                                )
                            ]
                        ]
                    ),
                )
            return
        elif action == "health":
            await callback.answer("⏳ Checking OCI account health...")
            accounts = await account_service.list_accounts(callback.from_user.id)
            if callback.message is not None:
                if not accounts:
                    await callback.message.edit_text("No OCI profiles linked yet.")
                    return
                await callback.message.edit_text("⏳ Testing OCI API & Auth for all profiles...")
                lines = ["<b>🩺 OCI Account Health Report</b>\n"]
                for acc in accounts:
                    res = await account_service.check_account_health(callback.from_user.id, acc.id)
                    badge = "🟢 Healthy" if res.healthy else "🔴 Error"
                    lines.append(
                        f"• <b>{html.escape(res.profile_name)}</b> ({html.escape(res.region)}): "
                        f"{badge}\n  <i>{html.escape(res.status_message[:120])}</i>"
                    )
                await callback.message.edit_text(
                    "\n".join(lines),
                    parse_mode="HTML",
                    reply_markup=InlineKeyboardMarkup(
                        inline_keyboard=[
                            [
                                InlineKeyboardButton(
                                    text="⬅️ Back to Accounts", callback_data="acc:list:0"
                                )
                            ]
                        ]
                    ),
                )
            return
        elif action in ("list", "page"):
            await callback.answer()

        page = int(account_id) if action in ("list", "page") and account_id.isdigit() else 0
        accounts = await account_service.list_accounts(callback.from_user.id)
        if callback.message is not None:
            if accounts:
                await callback.message.edit_text(
                    f"Your OCI Profiles ({len(accounts)} total — tap to switch or disconnect):",
                    reply_markup=build_accounts_keyboard(accounts, page=page),
                )
            else:
                await callback.message.edit_text("All OCI profiles disconnected.")
    except DomainError as exc:
        await callback.answer(str(exc), show_alert=True)

@router.message(ConnectAccountStates.waiting_vcn_spec)
async def receive_new_vcn_spec(
    message: Message, state: FSMContext, account_service: AccountService
) -> None:
    """Create a new VCN with IGW & Public Subnet from user input or /empty default."""
    if message.from_user is None:
        return
    raw = (message.text or "").strip()
    if raw in ("/cancel", "/exit"):
        await state.clear()
        await message.answer("VCN creation cancelled.")
        return
    if raw == "/empty" or not raw:
        name, cidr = "teleoci-vcn", "10.0.0.0/16"
    else:
        parts = raw.split(maxsplit=1)
        name = parts[0][:40]
        cidr = parts[1].strip() if len(parts) > 1 else "10.0.0.0/16"
    data = await state.get_data()
    acc_id = data.get("new_vcn_acc_id", "")
    await state.clear()
    wait_msg = await message.answer("⏳ Creating VCN, Internet Gateway & Public Subnet...")
    try:
        vcn = await account_service.create_vcn(
            message.from_user.id, acc_id, display_name=name, cidr_block=cidr
        )
        await wait_msg.edit_text(
            f"✅ Created VCN <b>{html.escape(vcn.display_name)}</b> "
            f"(<code>{html.escape(vcn.cidr_block)}</code>) with Internet Gateway & Public Subnet.",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="🌐 View VCNs", callback_data=f"acc:vcns:{acc_id}"
                        ),
                        InlineKeyboardButton(text="✖️ Close", callback_data="msg:close"),
                    ]
                ]
            ),
        )
    except (DomainError, OciError, ValueError) as exc:
        await wait_msg.edit_text(f"Failed to create VCN: {exc}")
