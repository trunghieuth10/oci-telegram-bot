"""Application services: multi-tenant accounts, compute ops, sniper, and event watcher."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable, Dict, FrozenSet, List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx

from oci_bot.domain.models import (
    AccountHealthResult,
    AccountNotFoundError,
    AdvancedLaunchOptions,
    AlwaysFreePolicy,
    AuthMode,
    BurstableBaseline,
    CompartmentInfo,
    ConsoleConnectionInfo,
    DecryptedOciCredentials,
    DomainError,
    FeatureLockedError,
    HuntJob,
    HuntTemplate,
    ImageOption,
    InstanceAction,
    InstanceDetails,
    InstancePerformanceMetrics,
    InstanceSummary,
    JobNotFoundError,
    JobStatus,
    OciAccount,
    PlanConfig,
    QuotaExceededError,
    SecurityListSummary,
    ShapeConfig,
    ShapeOption,
    SniperAnalytics,
    SshKeyRecord,
    SubnetOption,
    TierEntitlements,
    TierPolicy,
    User,
    UserRole,
    UserTier,
    VcnInfo,
    VmSchedule,
    VnicInfo,
    VolumeBackupInfo,
    VolumeInfo,
    WorkRequestStatus,
    async_validate_public_http_url,
)
from oci_bot.infrastructure.crypto.vault import AesGcmVault
from oci_bot.infrastructure.db.repository import SqliteRepository
from oci_bot.infrastructure.oci.client import (
    OciAuthError,
    OciCapacityError,
    OciClientAdapter,
    OciError,
    OciRateLimitError,
)
from oci_bot.infrastructure.ssh.session_manager import (
    compute_ssh_fingerprint,
    derive_public_key_from_pem,
    generate_ephemeral_ed25519_keypair,
    generate_rsa_4096_keypair,
)

logger = logging.getLogger(__name__)

NotificationCallback = Callable[[int, str], Awaitable[None]]


class AccountService:
    """Manages Telegram tenant registration and encrypted OCI account profiles."""

    def __init__(
        self,
        repo: SqliteRepository,
        vault: AesGcmVault,
        oci_client: OciClientAdapter,
        admin_ids: frozenset[int] = frozenset(),
        default_max_accounts: int = 5,
        default_max_jobs: int = 3,
    ) -> None:
        self._repo = repo
        self._vault = vault
        self._oci = oci_client
        self._admin_ids = admin_ids
        self._default_max_accounts = default_max_accounts
        self._default_max_jobs = default_max_jobs

    async def ensure_user(self, telegram_user_id: int, username: Optional[str]) -> User:
        """Create or update a Telegram user tenant record with tier defaults."""
        is_env_admin = telegram_user_id in self._admin_ids
        existing = await self._repo.get_user(telegram_user_id)
        if existing is not None:
            role = UserRole.ADMIN if is_env_admin else existing.role
            is_admin = is_env_admin or existing.is_admin or role == UserRole.ADMIN
            user = User(
                telegram_user_id=telegram_user_id,
                username=username or existing.username,
                is_admin=is_admin,
                role=role,
                max_accounts=existing.max_accounts,
                max_concurrent_jobs=existing.max_concurrent_jobs,
                tier=existing.tier,
                tier_expires_at=existing.tier_expires_at,
                is_banned=existing.is_banned,
                vault_salt=existing.vault_salt,
                vault_verifier=existing.vault_verifier,
                vault_verifier_nonce=existing.vault_verifier_nonce,
                timezone_name=existing.timezone_name,
            )
            return await self._repo.upsert_user(user)

        role = UserRole.ADMIN if is_env_admin else UserRole.USER
        default_tier = UserTier.VIP if is_env_admin else UserTier.FREE
        ent = TierPolicy.for_user(
            User(
                telegram_user_id=telegram_user_id,
                username=username,
                is_admin=is_env_admin,
                role=role,
                tier=default_tier,
            ),
            is_superadmin=is_env_admin,
        )
        user = User(
            telegram_user_id=telegram_user_id,
            username=username,
            is_admin=is_env_admin,
            role=role,
            max_accounts=ent.max_accounts,
            max_concurrent_jobs=ent.max_concurrent_jobs,
            tier=default_tier,
        )
        return await self._repo.upsert_user(user)

    async def get_entitlements(self, telegram_user_id: int) -> TierEntitlements:
        """Resolve effective tier entitlements for a Telegram user."""
        user = await self.ensure_user(telegram_user_id, None)
        return TierPolicy.for_user(user, is_superadmin=(telegram_user_id in self._admin_ids))

    async def sync_plans_cache(self) -> List[PlanConfig]:
        """Load plans from SQLite and refresh TierPolicy dynamic quota cache."""
        plans = await self._repo.list_plans()
        TierPolicy.set_dynamic_plans({p.name: p for p in plans})
        return plans

    async def list_plans(self) -> List[PlanConfig]:
        return await self.sync_plans_cache()

    async def save_plan(self, plan: PlanConfig) -> PlanConfig:
        await self._repo.upsert_plan(plan)
        await self.sync_plans_cache()
        return await self._repo.get_plan(plan.name)  # type: ignore[return-value]

    async def delete_plan(self, name: str) -> bool:
        deleted = await self._repo.delete_plan(name)
        await self.sync_plans_cache()
        return deleted

    async def grant_plan(
        self, telegram_user_id: int, plan_name: str, days: int = 30
    ) -> User:
        """Assign any built-in or custom plan to a Telegram user."""
        await self.ensure_user(telegram_user_id, None)
        await self.sync_plans_cache()
        key = plan_name.strip().upper()
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
            if key != "FREE" and days > 0
            else None
        )
        ent = TierPolicy.for_plan_name(key)
        await self._repo.update_user_plan(
            telegram_user_id, key, expires_at, ent.max_accounts, ent.max_concurrent_jobs
        )
        return await self._repo.get_user(telegram_user_id)  # type: ignore[return-value]

    async def grant_tier(
        self, telegram_user_id: int, tier: UserTier, days: int = 30
    ) -> User:
        """Upgrade or downgrade a user's subscription tier and quotas."""
        await self.ensure_user(telegram_user_id, None)
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
            if tier != UserTier.FREE and days > 0
            else None
        )
        ent = TierPolicy.for_user(
            User(telegram_user_id=telegram_user_id, username=None, tier=tier)
        )
        await self._repo.update_user_tier(
            telegram_user_id, tier, expires_at, ent.max_accounts, ent.max_concurrent_jobs
        )
        return await self._repo.get_user(telegram_user_id)  # type: ignore[return-value]

    async def set_user_role(self, telegram_user_id: int, role: UserRole) -> User:
        """Promote or demote a user between USER, MODERATOR, and ADMIN."""
        await self.ensure_user(telegram_user_id, None)
        await self._repo.set_user_role(telegram_user_id, role)
        if role in (UserRole.ADMIN, UserRole.MODERATOR):
            ent = TierPolicy.for_user(
                User(telegram_user_id=telegram_user_id, username=None, role=role)
            )
            await self._repo.update_user_tier(
                telegram_user_id, UserTier.VIP, None, ent.max_accounts, ent.max_concurrent_jobs
            )
        return await self._repo.get_user(telegram_user_id)  # type: ignore[return-value]

    async def ban_user(self, telegram_user_id: int, banned: bool) -> None:
        """Ban or unban a Telegram user (SuperAdmins cannot be banned)."""
        if banned and telegram_user_id in self._admin_ids:
            raise DomainError("Cannot ban a SuperAdmin.")
        await self.ensure_user(telegram_user_id, None)
        await self._repo.set_user_banned(telegram_user_id, banned)

    async def list_all_users(self) -> List[User]:
        """List registered users for admin management."""
        return await self._repo.list_users()

    async def connect_account(
        self,
        telegram_user_id: int,
        username: Optional[str],
        *,
        profile_name: str,
        tenancy_ocid: str,
        user_ocid: str = "",
        fingerprint: str = "",
        region: str,
        private_key_pem: str = "",
        allow_paid: bool = False,
        auth_mode: AuthMode = AuthMode.API_KEY,
    ) -> tuple[OciAccount, str]:
        """Validate OCI credentials (API Key or Instance Principal) and store encrypted."""
        user = await self.ensure_user(telegram_user_id, username)
        ent = TierPolicy.for_user(user, is_superadmin=(telegram_user_id in self._admin_ids))
        existing = await self._repo.list_accounts(telegram_user_id)
        if len(existing) >= ent.max_accounts:
            raise QuotaExceededError(
                f"Account limit reached ({ent.max_accounts} on {ent.plan_name} plan). "
                "Upgrade via /upgrade or remove an old profile."
            )

        if auth_mode != AuthMode.API_KEY:
            raise DomainError(
                "Instance Principal authentication is disabled. Please use API Key."
            )
        secret_payload = private_key_pem.strip()
        temp_creds = DecryptedOciCredentials(
            account_id="pending",
            telegram_user_id=telegram_user_id,
            profile_name=profile_name,
            tenancy_ocid=tenancy_ocid.strip(),
            user_ocid=user_ocid.strip(),
            fingerprint=fingerprint.strip(),
            region=region.strip(),
            private_key_pem=secret_payload,
            allow_paid=allow_paid,
            auth_mode=auth_mode,
        )
        oci_username = await self._oci.validate_credentials(temp_creds)

        ciphertext, nonce = self._vault.encrypt(secret_payload, telegram_user_id)
        account = OciAccount(
            id=str(uuid.uuid4()),
            telegram_user_id=telegram_user_id,
            profile_name=profile_name.strip(),
            tenancy_ocid=temp_creds.tenancy_ocid,
            user_ocid=temp_creds.user_ocid,
            fingerprint=temp_creds.fingerprint,
            region=temp_creds.region,
            encrypted_private_key=ciphertext,
            key_nonce=nonce,
            is_active=len(existing) == 0,
            allow_paid=allow_paid,
            auth_mode=auth_mode,
        )
        await self._repo.add_account(account)
        logger.info("Connected OCI profile '%s' for tenant %s", profile_name, telegram_user_id)
        return account, oci_username


    async def set_user_timezone(self, telegram_user_id: int, timezone_name: str) -> str:
        """Validate and store a user's preferred IANA timezone."""
        cleaned = timezone_name.strip()
        ZoneInfo(cleaned)  # Raises ZoneInfoNotFoundError if invalid
        await self.ensure_user(telegram_user_id, None)
        await self._repo.update_user_timezone(telegram_user_id, cleaned)
        return cleaned

    async def check_account_health(
        self, telegram_user_id: int, account_id: str
    ) -> AccountHealthResult:
        """Validate live OCI API connectivity & auth for a specific account."""
        account = await self._repo.get_account(telegram_user_id, account_id)
        if account is None:
            raise AccountNotFoundError("OCI account not found.")
        creds = await self.get_decrypted_credentials(telegram_user_id, account_id)
        now = datetime.now(timezone.utc)
        try:
            await self._oci.validate_credentials(creds)
            return AccountHealthResult(
                account_id=account.id,
                profile_name=account.profile_name,
                telegram_user_id=telegram_user_id,
                region=account.region,
                healthy=True,
                status_message="Healthy (OCI API & Auth OK)",
                checked_at=now,
            )
        except Exception as exc:
            return AccountHealthResult(
                account_id=account.id,
                profile_name=account.profile_name,
                telegram_user_id=telegram_user_id,
                region=account.region,
                healthy=False,
                status_message=str(exc),
                checked_at=now,
            )

    async def list_accounts(self, telegram_user_id: int) -> List[OciAccount]:
        """Return all OCI profiles owned by a Telegram user."""
        return await self._repo.list_accounts(telegram_user_id)

    async def get_active_account(self, telegram_user_id: int) -> OciAccount:
        """Return the currently active OCI profile for a Telegram user."""
        account = await self._repo.get_active_account(telegram_user_id)
        if account is None:
            raise AccountNotFoundError(
                "No active OCI account selected. Use /connect or /accounts."
            )
        return account

    async def switch_active_account(self, telegram_user_id: int, account_id: str) -> None:
        """Set the active OCI profile for a Telegram user."""
        ok = await self._repo.set_active_account(telegram_user_id, account_id)
        if not ok:
            raise AccountNotFoundError("Requested OCI profile was not found.")

    async def disconnect_account(self, telegram_user_id: int, account_id: str) -> None:
        """Delete an OCI profile owned by a Telegram user."""
        ok = await self._repo.delete_account(telegram_user_id, account_id)
        if not ok:
            raise AccountNotFoundError("Requested OCI profile was not found.")

    async def list_compartments(
        self, telegram_user_id: int, account_id: str
    ) -> List[CompartmentInfo]:
        """List accessible compartments for an OCI account."""
        creds = await self.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.list_compartments(creds)

    async def set_active_compartment(
        self, telegram_user_id: int, account_id: str, compartment_ocid: Optional[str]
    ) -> None:
        """Switch the active compartment OCID for an OCI account."""
        await self._repo.update_account_compartment(telegram_user_id, account_id, compartment_ocid)

    async def list_vcns(self, telegram_user_id: int, account_id: str) -> List[VcnInfo]:
        """List VCNs in the account's active compartment."""
        creds = await self.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.list_vcns(creds)

    async def create_vcn(
        self,
        telegram_user_id: int,
        account_id: str,
        display_name: str,
        cidr_block: str = "10.0.0.0/16",
        create_public_subnet: bool = True,
    ) -> VcnInfo:
        """Create a new VCN (with optional Public Subnet & IGW) in active compartment."""
        creds = await self.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.create_vcn(
            creds, display_name, cidr_block=cidr_block, create_public_subnet=create_public_subnet
        )

    async def delete_vcn(self, telegram_user_id: int, account_id: str, vcn_id: str) -> None:
        """Delete an empty VCN in the account's active compartment."""
        creds = await self.get_decrypted_credentials(telegram_user_id, account_id)
        await self._oci.delete_vcn(creds, vcn_id)

    async def get_decrypted_credentials(
        self, telegram_user_id: int, account_id: Optional[str] = None
    ) -> DecryptedOciCredentials:
        """Decrypt the requested (or currently active) OCI profile in memory."""
        account = (
            await self._repo.get_account(telegram_user_id, account_id)
            if account_id
            else await self._repo.get_active_account(telegram_user_id)
        )
        if account is None:
            raise AccountNotFoundError(
                "No active OCI profile found. Use /connect to link an account."
            )
        pem = self._vault.decrypt(
            account.encrypted_private_key, account.key_nonce, telegram_user_id
        )
        return DecryptedOciCredentials(
            account_id=account.id,
            telegram_user_id=account.telegram_user_id,
            profile_name=account.profile_name,
            tenancy_ocid=account.tenancy_ocid,
            user_ocid=account.user_ocid,
            fingerprint=account.fingerprint,
            region=account.region,
            private_key_pem=pem,
            allow_paid=account.allow_paid,
            auth_mode=account.auth_mode,
            compartment_ocid=account.compartment_ocid,
        )


class SshKeyVaultService:
    """Manages per-user encrypted SSH keypairs with optional user-passphrase encryption."""

    _VAULT_CHECK_MARKER = "TELEOCI_VAULT_VERIFIED_V1"

    def __init__(
        self,
        repo: SqliteRepository,
        vault: AesGcmVault,
        admin_ids: Optional[FrozenSet[int]] = None,
    ) -> None:
        self._repo = repo
        self._vault = vault
        self._admin_ids = admin_ids or frozenset()
        self._unlocked_keys: Dict[int, bytes] = {}

    async def _require_vault_access(self, telegram_user_id: int) -> User:
        user = await self._repo.get_user(telegram_user_id)
        if user is None:
            user = await self._repo.upsert_user(
                User(telegram_user_id=telegram_user_id, username=None)
            )
        ent = TierPolicy.for_user(user, is_superadmin=(telegram_user_id in self._admin_ids))
        if not ent.allow_key_vault:
            raise FeatureLockedError(
                "Encrypted SSH Key Vault requires PRO or VIP tier. Use /upgrade to unlock."
            )
        return user

    def is_unlocked(self, telegram_user_id: int) -> bool:
        """Return True if user's passphrase-derived key is currently unlocked in RAM."""
        return telegram_user_id in self._unlocked_keys

    def lock_vault(self, telegram_user_id: int) -> None:
        """Wipe the user's passphrase-derived key from RAM."""
        self._unlocked_keys.pop(telegram_user_id, None)

    async def has_passphrase(self, telegram_user_id: int) -> bool:
        """Check whether the user has configured a custom vault passphrase."""
        user = await self._repo.get_user(telegram_user_id)
        return bool(user and user.vault_salt and user.vault_verifier)

    async def set_passphrase(self, telegram_user_id: int, passphrase: str) -> None:
        """Set a custom vault passphrase and re-encrypt existing vault keys with it."""
        user = await self._require_vault_access(telegram_user_id)
        if len(passphrase) < 6:
            raise ValueError("Vault passphrase must be at least 6 characters.")
        if user.vault_salt is not None and not self.is_unlocked(telegram_user_id):
            raise PermissionError("Unlock your vault with the current passphrase first.")

        salt = os.urandom(16)
        derived_key = self._vault.derive_key_from_passphrase(passphrase, salt)
        verifier, v_nonce = self._vault.encrypt_with_key(
            derived_key, self._VAULT_CHECK_MARKER, telegram_user_id
        )

        # Re-encrypt any existing private keys in the user's vault
        existing_keys = await self._repo.list_ssh_keys(telegram_user_id)
        old_user_key = self._unlocked_keys.get(telegram_user_id)
        for rec in existing_keys:
            if rec.encrypted_private_key is None or rec.key_nonce is None:
                continue
            if rec.is_passphrase_protected and old_user_key is not None:
                plain = self._vault.decrypt_with_key(
                    old_user_key, rec.encrypted_private_key, rec.key_nonce, telegram_user_id
                )
            else:
                plain = self._vault.decrypt(
                    rec.encrypted_private_key, rec.key_nonce, telegram_user_id
                )
            new_ct, new_nonce = self._vault.encrypt_with_key(
                derived_key, plain, telegram_user_id
            )
            await self._repo.update_ssh_key_ciphertext(
                telegram_user_id, rec.id, new_ct, new_nonce, True
            )

        await self._repo.set_user_vault_passphrase(telegram_user_id, salt, verifier, v_nonce)
        self._unlocked_keys[telegram_user_id] = derived_key

    async def unlock_vault(self, telegram_user_id: int, passphrase: str) -> bool:
        """Verify user passphrase and cache derived AES-256 key in RAM."""
        user = await self._require_vault_access(telegram_user_id)
        if not user.vault_salt or not user.vault_verifier or not user.vault_verifier_nonce:
            return True
        derived_key = self._vault.derive_key_from_passphrase(passphrase, user.vault_salt)
        try:
            token = self._vault.decrypt_with_key(
                derived_key, user.vault_verifier, user.vault_verifier_nonce, telegram_user_id
            )
        except Exception:
            return False
        if token != self._VAULT_CHECK_MARKER:
            return False
        self._unlocked_keys[telegram_user_id] = derived_key
        return True

    async def remove_passphrase(self, telegram_user_id: int, current_passphrase: str) -> bool:
        """Verify passphrase, re-encrypt keys to master vault key, and remove passphrase."""
        if not await self.unlock_vault(telegram_user_id, current_passphrase):
            return False
        derived_key = self._unlocked_keys[telegram_user_id]
        for rec in await self._repo.list_ssh_keys(telegram_user_id):
            if rec.encrypted_private_key is None or rec.key_nonce is None:
                continue
            if rec.is_passphrase_protected:
                plain = self._vault.decrypt_with_key(
                    derived_key, rec.encrypted_private_key, rec.key_nonce, telegram_user_id
                )
                new_ct, new_nonce = self._vault.encrypt(plain, telegram_user_id)
                await self._repo.update_ssh_key_ciphertext(
                    telegram_user_id, rec.id, new_ct, new_nonce, False
                )
        await self._repo.set_user_vault_passphrase(telegram_user_id, None, None, None)
        self.lock_vault(telegram_user_id)
        return True

    def _encrypt_secret_for_user(
        self, user: User, plaintext: str
    ) -> tuple[bytes, bytes, bool]:
        if user.vault_salt is not None:
            user_key = self._unlocked_keys.get(user.telegram_user_id)
            if user_key is None:
                raise PermissionError("Vault is locked. Unlock it in /vault first.")
            ct, nonce = self._vault.encrypt_with_key(user_key, plaintext, user.telegram_user_id)
            return ct, nonce, True
        ct, nonce = self._vault.encrypt(plaintext, user.telegram_user_id)
        return ct, nonce, False

    async def generate_and_store_key(
        self,
        telegram_user_id: int,
        username: Optional[str],
        *,
        name: str,
        key_type: str = "ed25519",
    ) -> SshKeyRecord:
        """Generate a new Ed25519 or RSA-4096 keypair and store it encrypted."""
        user = await self._require_vault_access(telegram_user_id)
        if key_type == "rsa4096":
            priv_pem, pub_key = generate_rsa_4096_keypair()
        else:
            priv_pem, pub_key = generate_ephemeral_ed25519_keypair()

        ciphertext, nonce, is_pp = self._encrypt_secret_for_user(user, priv_pem)
        record = SshKeyRecord(
            id=str(uuid.uuid4()),
            telegram_user_id=telegram_user_id,
            name=name.strip(),
            key_type=key_type,
            public_key=pub_key,
            encrypted_private_key=ciphertext,
            key_nonce=nonce,
            fingerprint=compute_ssh_fingerprint(pub_key),
            is_passphrase_protected=is_pp,
        )
        await self._repo.add_ssh_key(record)
        return record

    async def upload_and_store_key(
        self,
        telegram_user_id: int,
        username: Optional[str],
        *,
        name: str,
        key_material: str,
    ) -> SshKeyRecord:
        """Store an uploaded public key or PEM private key (auto-deriving public key)."""
        user = await self._require_vault_access(telegram_user_id)
        cleaned = key_material.strip()
        if "PRIVATE KEY-----" in cleaned:
            pub_key = derive_public_key_from_pem(cleaned)
            ciphertext, nonce, is_pp = self._encrypt_secret_for_user(user, cleaned)
            key_type = "ed25519" if "ssh-ed25519" in pub_key else "rsa"
        elif cleaned.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
            pub_key = cleaned
            ciphertext, nonce, is_pp = None, None, False
            key_type = "public_only"
        else:
            raise ValueError(
                "Unrecognized SSH key format. Provide a PEM private key or OpenSSH public key."
            )

        record = SshKeyRecord(
            id=str(uuid.uuid4()),
            telegram_user_id=telegram_user_id,
            name=name.strip(),
            key_type=key_type,
            public_key=pub_key,
            encrypted_private_key=ciphertext,
            key_nonce=nonce,
            fingerprint=compute_ssh_fingerprint(pub_key),
            is_passphrase_protected=is_pp,
        )
        await self._repo.add_ssh_key(record)
        return record

    async def list_keys(self, telegram_user_id: int) -> List[SshKeyRecord]:
        """List all stored SSH keys belonging to the calling Telegram user."""
        await self._require_vault_access(telegram_user_id)
        return await self._repo.list_ssh_keys(telegram_user_id)

    async def get_key(self, telegram_user_id: int, key_id: str) -> SshKeyRecord:
        """Retrieve a stored SSH key record scoped to the calling Telegram user."""
        await self._require_vault_access(telegram_user_id)
        record = await self._repo.get_ssh_key(telegram_user_id, key_id)
        if record is None:
            raise AccountNotFoundError("SSH key not found in your vault.")
        return record

    async def get_decrypted_private_key(self, telegram_user_id: int, key_id: str) -> str:
        """Decrypt a stored private key in memory for an SSH session."""
        record = await self.get_key(telegram_user_id, key_id)
        if record.encrypted_private_key is None or record.key_nonce is None:
            raise ValueError("This vault entry only contains a public key.")
        if record.is_passphrase_protected:
            user_key = self._unlocked_keys.get(telegram_user_id)
            if user_key is None:
                raise PermissionError(
                    "Vault is locked. Run /vault and unlock with your passphrase first."
                )
            return self._vault.decrypt_with_key(
                user_key, record.encrypted_private_key, record.key_nonce, telegram_user_id
            )
        return self._vault.decrypt(
            record.encrypted_private_key, record.key_nonce, telegram_user_id
        )

    async def delete_key(self, telegram_user_id: int, key_id: str) -> None:
        """Permanently delete a stored SSH key from the user's vault."""
        await self._require_vault_access(telegram_user_id)
        ok = await self._repo.delete_ssh_key(telegram_user_id, key_id)
        if not ok:
            raise AccountNotFoundError("SSH key not found in your vault.")


class ComputeService:
    """Interactive OCI compute, VNIC, and console operations scoped to the calling tenant."""

    def __init__(self, accounts: AccountService, oci_client: OciClientAdapter) -> None:
        self._accounts = accounts
        self._oci = oci_client

    async def list_instances(self, telegram_user_id: int) -> List[InstanceSummary]:
        """List compute instances for the user's active OCI profile."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.list_instances(creds)

    async def get_instance_details(
        self, telegram_user_id: int, instance_id: str
    ) -> InstanceDetails:
        """Fetch full GetInstance details including VNICs and metadata."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.get_instance(creds, instance_id)

    async def get_instance_performance(
        self,
        telegram_user_id: int,
        instance_id: str,
        compartment_id: str,
        *,
        window_minutes: int = 60,
        window_label: str = "1h",
    ) -> InstancePerformanceMetrics:
        """Retrieve OCI Monitoring performance metrics for an instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.get_instance_performance(
            creds,
            instance_id,
            compartment_id,
            window_minutes=window_minutes,
            window_label=window_label,
        )

    async def update_instance(
        self,
        telegram_user_id: int,
        instance_id: str,
        *,
        display_name: Optional[str] = None,
        freeform_tags: Optional[Dict[str, str]] = None,
    ) -> None:
        """Rename an instance or update its freeform tags."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.update_instance(
            creds, instance_id, display_name=display_name, freeform_tags=freeform_tags
        )

    async def change_compartment(
        self, telegram_user_id: int, instance_id: str, compartment_id: str
    ) -> None:
        """Move an instance to another compartment."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.change_compartment(creds, instance_id, compartment_id)

    async def get_work_request(
        self, telegram_user_id: int, work_request_id: str
    ) -> WorkRequestStatus:
        """Check status of an asynchronous OCI Work Request."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.get_work_request(creds, work_request_id)

    async def list_vnics(self, telegram_user_id: int, instance_id: str) -> List[VnicInfo]:
        """List all VNICs attached to an instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.list_vnics(creds, instance_id)

    async def list_subnets(self, telegram_user_id: int) -> List[SubnetOption]:
        """List available subnets in the active account's compartment."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.list_subnets(creds)

    async def attach_vnic(
        self,
        telegram_user_id: int,
        instance_id: str,
        subnet_id: Optional[str] = None,
        *,
        display_name: str = "secondary-vnic",
        assign_public_ip: bool = True,
    ) -> str:
        """Attach a new VNIC to an instance (auto-resolving public subnet if omitted)."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        target_subnet = subnet_id or await self._oci.ensure_public_subnet(creds)
        return await self._oci.attach_vnic(
            creds,
            instance_id,
            target_subnet,
            display_name=display_name,
            assign_public_ip=assign_public_ip,
        )

    async def detach_vnic(self, telegram_user_id: int, vnic_attachment_id: str) -> None:
        """Detach a secondary VNIC from an instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.detach_vnic(creds, vnic_attachment_id)

    async def create_console_connection(
        self, telegram_user_id: int, instance_id: str, ssh_public_key: str
    ) -> ConsoleConnectionInfo:
        """Create an OCI serial console connection for an instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.create_console_connection(creds, instance_id, ssh_public_key)

    async def execute_action(
        self,
        telegram_user_id: int,
        instance_id: str,
        action: InstanceAction,
        *,
        preserve_boot_volume: bool = False,
    ) -> None:
        """Execute a power or terminate action on an instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.perform_instance_action(
            creds, instance_id, action, preserve_boot_volume=preserve_boot_volume
        )


    async def get_instance_security_list(
        self, telegram_user_id: int, instance_id: str
    ) -> SecurityListSummary:
        """Fetch the primary Security List and ingress rules for an instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.get_instance_security_list(creds, instance_id)

    async def add_security_ingress_rule(
        self,
        telegram_user_id: int,
        security_list_id: str,
        *,
        protocol: str,
        cidr: str,
        port_min: Optional[int],
        port_max: Optional[int],
        description: str = "Added via TeleOCI",
    ) -> None:
        """Add an ingress rule to an OCI Security List."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.add_security_ingress_rule(
            creds,
            security_list_id,
            protocol=protocol,
            cidr=cidr,
            port_min=port_min,
            port_max=port_max,
            description=description,
        )

    async def remove_security_ingress_rule(
        self, telegram_user_id: int, security_list_id: str, rule_index: int
    ) -> None:
        """Remove an ingress rule by index from an OCI Security List."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.remove_security_ingress_rule(creds, security_list_id, rule_index)

    async def add_security_rule(
        self,
        telegram_user_id: int,
        security_list_id: str,
        *,
        direction: str,
        protocol: str,
        cidr: str,
        port_min: Optional[int],
        port_max: Optional[int],
        description: str = "Added via TeleOCI",
    ) -> None:
        """Add an INGRESS or EGRESS rule to an OCI Security List."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.add_security_rule(
            creds,
            security_list_id,
            direction=direction,
            protocol=protocol,
            cidr=cidr,
            port_min=port_min,
            port_max=port_max,
            description=description,
        )

    async def remove_security_rule(
        self,
        telegram_user_id: int,
        security_list_id: str,
        direction: str,
        rule_index: int,
    ) -> None:
        """Remove an INGRESS or EGRESS rule by index from an OCI Security List."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.remove_security_rule(creds, security_list_id, direction, rule_index)

    async def rotate_vnic_public_ip(
        self, telegram_user_id: int, vnic_id: str
    ) -> str:
        """Rotate the ephemeral public IP on a VNIC."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.rotate_vnic_public_ip(creds, vnic_id)

    async def list_instance_volumes(
        self, telegram_user_id: int, instance_id: str
    ) -> tuple[List[VolumeInfo], int]:
        """List attached volumes for an instance and total compartment GB used."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.list_instance_volumes(creds, instance_id)

    async def list_volume_backups(
        self, telegram_user_id: int, volume_id: str, is_boot: bool
    ) -> List[VolumeBackupInfo]:
        """List backups for a boot or block volume."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.list_volume_backups(creds, volume_id, is_boot)

    async def create_volume_backup(
        self,
        telegram_user_id: int,
        volume_id: str,
        is_boot: bool,
        display_name: str,
    ) -> VolumeBackupInfo:
        """Create an incremental backup of a boot or block volume."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.create_volume_backup(creds, volume_id, is_boot, display_name)

    async def resize_volume(
        self, telegram_user_id: int, volume_id: str, is_boot: bool, new_size_gb: int
    ) -> VolumeInfo:
        """Expand a boot or block volume to a larger size in GB."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.resize_volume(creds, volume_id, is_boot, new_size_gb)

    async def rename_volume(
        self, telegram_user_id: int, volume_id: str, is_boot: bool, new_name: str
    ) -> VolumeInfo:
        """Rename a boot or block volume."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        return await self._oci.rename_volume(creds, volume_id, is_boot, new_name)

    async def detach_volume(self, telegram_user_id: int, attachment_id: str) -> None:
        """Detach a block volume from its instance."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.detach_volume(creds, attachment_id)

    async def delete_volume_backup(
        self, telegram_user_id: int, backup_id: str, is_boot: bool
    ) -> None:
        """Delete a boot or block volume backup."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id)
        await self._oci.delete_volume_backup(creds, backup_id, is_boot)


class SniperEngine:
    """Manages concurrent background OCI instance-hunting jobs across tenants."""

    def __init__(
        self,
        repo: SqliteRepository,
        accounts: AccountService,
        oci_client: OciClientAdapter,
        notifier: Optional[NotificationCallback] = None,
        min_retry_seconds: float = 110.0,
        max_retry_seconds: float = 125.0,
        report_interval_seconds: float = 10800.0,
        log_timezone: str = "Asia/Ho_Chi_Minh",
    ) -> None:
        self._repo = repo
        self._accounts = accounts
        self._oci = oci_client
        self._notifier = notifier
        self._min_retry_seconds = min_retry_seconds
        self._max_retry_seconds = max_retry_seconds
        self._report_interval_seconds = report_interval_seconds
        try:
            self._log_tz = ZoneInfo(log_timezone)
        except ZoneInfoNotFoundError:
            self._log_tz = timezone.utc  # type: ignore[assignment]
        self._tasks: Dict[str, asyncio.Task[None]] = {}
        self._logs: Dict[int, deque[str]] = defaultdict(lambda: deque(maxlen=500))
        self._job_logs: Dict[tuple[int, str], deque[str]] = defaultdict(
            lambda: deque(maxlen=500)
        )
        self._rate_limit_counts: Dict[str, int] = defaultdict(int)
        self._started_at: Dict[str, float] = {}
        self._last_report_at: Dict[str, float] = {}
        self._user_tzs: Dict[int, ZoneInfo] = {}

    def set_default_timezone(self, tz_name: str) -> None:
        """Update default log timezone from Software Config."""
        try:
            self._log_tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            pass

    def set_user_timezone_cache(self, telegram_user_id: int, tz_name: str) -> None:
        """Update the in-memory timezone cache for immediate log formatting."""
        try:
            self._user_tzs[telegram_user_id] = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            pass

    def _append_log(
        self, telegram_user_id: int, text: str, job_id: Optional[str] = None
    ) -> None:
        tz = self._user_tzs.get(telegram_user_id, self._log_tz)
        ts = datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S %Z")
        line = f"[{ts}] {text}"
        self._logs[telegram_user_id].append(line)
        if job_id is not None:
            self._job_logs[(telegram_user_id, job_id)].append(line)
        logger.info("Tenant %s | %s", telegram_user_id, text)

    def get_recent_logs(
        self, telegram_user_id: int, limit: int = 15, job_id: Optional[str] = None
    ) -> List[str]:
        """Return recent sniper log lines scoped by user and optionally by job_id."""
        if job_id is not None:
            entries = list(self._job_logs.get((telegram_user_id, job_id), ()))
        else:
            entries = list(self._logs.get(telegram_user_id, ()))
        return entries[-limit:]

    async def get_status_report(self, telegram_user_id: int) -> List[Dict[str, str]]:
        """Build detailed live status entries for all user sniper jobs."""
        jobs = await self._repo.list_jobs(telegram_user_id)
        now = time.monotonic()
        report: List[Dict[str, str]] = []
        for job in jobs[:10]:
            started = self._started_at.get(job.id)
            if started is not None:
                elapsed = int(now - started)
                h, rem = divmod(elapsed, 3600)
                m, s = divmod(rem, 60)
                uptime_str = f"{h}h {m}m {s}s"
            else:
                uptime_str = "N/A"
            report.append(
                {
                    "state": job.status.value,
                    "instance": job.display_name,
                    "shape": f"{job.shape} ({job.ocpus} OCPU / {job.memory_gb} GB RAM)",
                    "ad": job.availability_domain,
                    "attempts": str(job.attempts),
                    "rate_limits": str(self._rate_limit_counts.get(job.id, 0)),
                    "id": job.id,
                    "interval": (
                        f"{int(job.min_retry_seconds or self._min_retry_seconds)}-"
                        f"{int(job.max_retry_seconds or self._max_retry_seconds)}s"
                    ),
                    "report_sec": str(
                        int(
                            job.report_interval_seconds
                            if job.report_interval_seconds is not None
                            else self._report_interval_seconds
                        )
                    ),
                    "last_result": (
                        job.last_error or ("Provisioned" if job.instance_id else "Running")
                    ),
                    "uptime": uptime_str,
                }
            )
        return report

    def set_default_intervals(self, min_seconds: float, max_seconds: float) -> None:
        """Live-update default sniper retry intervals from Admin Panel."""
        self._min_retry_seconds = min_seconds
        self._max_retry_seconds = max_seconds

    def get_default_intervals(self) -> tuple[float, float]:
        """Return current default sniper retry interval bounds."""
        return self._min_retry_seconds, self._max_retry_seconds

    def set_notifier(self, notifier: NotificationCallback) -> None:
        """Attach a Telegram notification callback after bot initialization."""
        self._notifier = notifier

    async def _notify(self, telegram_user_id: int, message: str) -> None:
        if self._notifier is not None:
            user = await self._repo.get_user(telegram_user_id)
            if user is not None and user.is_banned:
                return
            try:
                await self._notifier(telegram_user_id, message)
            except Exception as exc:
                logger.warning("Failed to notify tenant %s: %s", telegram_user_id, exc)

    async def pause_all_user_jobs(self, telegram_user_id: int) -> int:
        """Pause all active/pending sniper jobs and cancel background tasks for a user."""
        jobs = await self._repo.list_jobs(telegram_user_id)
        paused = 0
        to_await: List[asyncio.Task[None]] = []
        for job in jobs:
            if job.status in (JobStatus.RUNNING, JobStatus.PENDING):
                job.status = JobStatus.PAUSED
                job.last_error = "Paused: account suspended"
                await self._repo.update_job(job)
                paused += 1
            task = self._tasks.pop(job.id, None)
            if task is not None and not task.done():
                task.cancel()
                to_await.append(task)
            self._started_at.pop(job.id, None)
            self._last_report_at.pop(job.id, None)
        if to_await:
            await asyncio.gather(*to_await, return_exceptions=True)
        return paused

    async def purge_user_jobs(self, telegram_user_id: int) -> int:
        """Cancel all running sniper tasks and wipe in-memory logs/state for a user."""
        jobs = await self._repo.list_jobs(telegram_user_id)
        cancelled = 0
        to_await: List[asyncio.Task[None]] = []
        for job in jobs:
            task = self._tasks.pop(job.id, None)
            if task is not None and not task.done():
                task.cancel()
                to_await.append(task)
                cancelled += 1
            self._started_at.pop(job.id, None)
            self._last_report_at.pop(job.id, None)
            self._rate_limit_counts.pop(job.id, None)
        if to_await:
            await asyncio.gather(*to_await, return_exceptions=True)
        self._logs.pop(telegram_user_id, None)
        for key in [k for k in self._job_logs if k[0] == telegram_user_id]:
            self._job_logs.pop(key, None)
        self._user_tzs.pop(telegram_user_id, None)
        return cancelled

    async def resume_pending_jobs(self) -> int:
        """Re-spawn worker tasks for any PENDING or RUNNING jobs after restart."""
        jobs = await self._repo.list_resumable_jobs()
        for job in jobs:
            self._spawn_worker(job)
        return len(jobs)

    async def discover_availability_domains(
        self, telegram_user_id: int, account_id: str
    ) -> List[str]:
        """Fetch Availability Domains for the selected OCI profile."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.list_availability_domains(creds)

    async def discover_fault_domains(
        self, telegram_user_id: int, account_id: str, availability_domain: str
    ) -> List[str]:
        """Fetch Fault Domains inside an Availability Domain."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.list_fault_domains(creds, availability_domain)

    async def discover_shapes(
        self,
        telegram_user_id: int,
        account_id: str,
        availability_domain: Optional[str] = None,
    ) -> List[ShapeOption]:
        """Fetch available compute shapes, filtered by Free Tier unless allow_paid is enabled."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id, account_id)
        shapes = await self._oci.list_shapes(creds, availability_domain=availability_domain)
        if creds.allow_paid:
            return shapes
        free_names = {AlwaysFreePolicy.FREE_ARM_SHAPE, AlwaysFreePolicy.FREE_MICRO_SHAPE}
        filtered = [s for s in shapes if s.shape in free_names]
        return filtered or [
            ShapeOption(shape=AlwaysFreePolicy.FREE_ARM_SHAPE, is_flexible=True),
            ShapeOption(shape=AlwaysFreePolicy.FREE_MICRO_SHAPE, is_flexible=False),
        ]

    async def discover_images(
        self, telegram_user_id: int, account_id: str, shape: str
    ) -> List[ImageOption]:
        """Fetch compatible OS images for the selected OCI profile and shape."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.list_images(creds, shape=shape)

    async def discover_subnets(
        self, telegram_user_id: int, account_id: str
    ) -> List[SubnetOption]:
        """Fetch existing subnets for the selected OCI profile."""
        creds = await self._accounts.get_decrypted_credentials(telegram_user_id, account_id)
        return await self._oci.list_subnets(creds)

    async def save_template_from_job(
        self, telegram_user_id: int, job_id: str, name: str
    ) -> HuntTemplate:
        """Save an existing sniper job configuration as a reusable 1-tap template."""
        job = await self.get_job(telegram_user_id, job_id)
        adv = self._deserialize_advanced(job.advanced_options_json)
        user_data_b64 = adv.custom_metadata.get("user_data") if adv is not None else None
        cloud_init: Optional[str] = None
        if user_data_b64:
            import base64

            try:
                cloud_init = base64.b64decode(user_data_b64.encode("ascii")).decode("utf-8")
            except Exception:
                cloud_init = None
        tpl = HuntTemplate(
            id=uuid.uuid4().hex[:12],
            telegram_user_id=telegram_user_id,
            name=name.strip()[:40] or job.display_name,
            account_id=job.account_id,
            shape=job.shape,
            ocpus=job.ocpus,
            memory_gb=job.memory_gb,
            boot_volume_gb=job.boot_volume_gb,
            availability_domain=job.availability_domain,
            image_id=job.image_id,
            subnet_id=job.subnet_id,
            display_name_prefix=job.display_name,
            cloud_init_script=cloud_init,
            ssh_public_key=job.ssh_public_key,
            created_at=datetime.now(timezone.utc),
        )
        return await self._repo.create_hunt_template(tpl)

    async def list_templates(self, telegram_user_id: int) -> List[HuntTemplate]:
        """List saved hunt templates for the calling user."""
        return await self._repo.list_hunt_templates(telegram_user_id)

    async def delete_template(self, telegram_user_id: int, template_id: str) -> bool:
        """Delete a saved hunt template."""
        return await self._repo.delete_hunt_template(telegram_user_id, template_id)

    async def launch_from_template(
        self, telegram_user_id: int, template_id: str, count: int = 1
    ) -> List[HuntJob]:
        """Launch one or more sniper jobs directly from a saved template."""
        tpl = await self._repo.get_hunt_template(telegram_user_id, template_id)
        if tpl is None:
            raise JobNotFoundError("Hunt template not found.")
        adv: Optional[AdvancedLaunchOptions] = None
        if tpl.cloud_init_script:
            import base64

            b64 = base64.b64encode(tpl.cloud_init_script.encode("utf-8")).decode("ascii")
            adv = AdvancedLaunchOptions(custom_metadata={"user_data": b64})
        return await self.start_multi_hunt(
            telegram_user_id,
            shape_config=ShapeConfig(
                shape=tpl.shape,
                ocpus=tpl.ocpus,
                memory_gb=tpl.memory_gb,
                boot_volume_gb=tpl.boot_volume_gb,
            ),
            ssh_public_key=tpl.ssh_public_key,
            display_name_prefix=tpl.display_name_prefix,
            count=count,
            account_id=tpl.account_id,
            availability_domain=(
                None if tpl.availability_domain == "AUTO_ALL" else tpl.availability_domain
            ),
            image_id=tpl.image_id,
            subnet_id=tpl.subnet_id,
            advanced=adv,
        )

    async def get_analytics(
        self, telegram_user_id: Optional[int] = None, tz_name: str = "Asia/Ho_Chi_Minh"
    ) -> SniperAnalytics:
        """Compute sniper success rates by shape, AD, and hour of day."""
        jobs = (
            await self._repo.list_jobs(telegram_user_id)
            if telegram_user_id is not None
            else await self._repo.list_all_jobs()
        )
        try:
            tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            tz = timezone.utc  # type: ignore[assignment]

        total = len(jobs)
        succeeded = sum(1 for j in jobs if j.status == JobStatus.SUCCEEDED)
        running = sum(
            1 for j in jobs if j.status in (JobStatus.RUNNING, JobStatus.PAUSED, JobStatus.PENDING)
        )
        failed_or_cancelled = total - succeeded - running
        rate = (succeeded / total * 100.0) if total else 0.0

        by_shape: Dict[str, list[int]] = defaultdict(lambda: [0, 0])
        by_ad: Dict[str, list[int]] = defaultdict(lambda: [0, 0])
        hour_counts: Dict[int, int] = defaultdict(int)
        for j in jobs:
            by_shape[j.shape][0] += 1
            ad_key = (
                "Auto (All ADs)" if j.availability_domain == "AUTO_ALL" else j.availability_domain
            )
            by_ad[ad_key][0] += 1
            if j.status == JobStatus.SUCCEEDED:
                by_shape[j.shape][1] += 1
                by_ad[ad_key][1] += 1
                upd = (
                    datetime.fromisoformat(j.updated_at)
                    if isinstance(j.updated_at, str)
                    else j.updated_at
                )
                hr = upd.astimezone(tz).hour
                hour_counts[hr] += 1

        best_hours = sorted(hour_counts.items(), key=lambda x: (-x[1], x[0]))[:5]
        return SniperAnalytics(
            total_jobs=total,
            succeeded_jobs=succeeded,
            running_jobs=running,
            failed_or_cancelled=failed_or_cancelled,
            success_rate_pct=round(rate, 1),
            by_shape={k: (v[0], v[1]) for k, v in by_shape.items()},
            by_ad={k: (v[0], v[1]) for k, v in by_ad.items()},
            best_hours=best_hours,
        )

    @staticmethod
    def _serialize_advanced(adv: Optional[AdvancedLaunchOptions]) -> Optional[str]:
        if adv is None:
            return None
        return json.dumps(
            {
                "fault_domain": adv.fault_domain,
                "ipxe_script": adv.ipxe_script,
                "custom_metadata": adv.custom_metadata,
                "baseline_ocpu_utilization": (
                    adv.baseline_ocpu_utilization.value
                    if adv.baseline_ocpu_utilization is not None
                    else None
                ),
                "is_shielded": adv.is_shielded,
                "is_confidential": adv.is_confidential,
                "capacity_reservation_id": adv.capacity_reservation_id,
                "disable_legacy_imds": adv.disable_legacy_imds,
            }
        )

    @staticmethod
    def _deserialize_advanced(raw: Optional[str]) -> Optional[AdvancedLaunchOptions]:
        if not raw:
            return None
        data = json.loads(raw)
        baseline_raw = data.get("baseline_ocpu_utilization")
        return AdvancedLaunchOptions(
            fault_domain=data.get("fault_domain"),
            ipxe_script=data.get("ipxe_script"),
            custom_metadata=data.get("custom_metadata") or {},
            baseline_ocpu_utilization=BurstableBaseline(baseline_raw) if baseline_raw else None,
            is_shielded=bool(data.get("is_shielded", False)),
            is_confidential=bool(data.get("is_confidential", False)),
            capacity_reservation_id=data.get("capacity_reservation_id"),
            disable_legacy_imds=bool(data.get("disable_legacy_imds", True)),
        )

    async def start_multi_hunt(
        self,
        telegram_user_id: int,
        *,
        shape_config: ShapeConfig,
        ssh_public_key: str,
        display_name_prefix: str,
        count: int = 1,
        account_id: Optional[str] = None,
        availability_domain: Optional[str] = None,
        image_id: Optional[str] = None,
        subnet_id: Optional[str] = None,
        advanced: Optional[AdvancedLaunchOptions] = None,
    ) -> List[HuntJob]:
        """Create and launch one or more concurrent instance sniper jobs."""
        if count < 1 or count > 5:
            raise ValueError("Concurrent instance count must be between 1 and 5 per batch.")

        user = await self._repo.get_user(telegram_user_id)
        if user is None:
            raise AccountNotFoundError("User profile not found. Run /start first.")
        self.set_user_timezone_cache(telegram_user_id, user.timezone_name)

        ent = TierPolicy.for_user(
            user, is_superadmin=(telegram_user_id in self._accounts._admin_ids)
        )
        active_count = await self._repo.count_active_jobs(telegram_user_id)
        if (
            telegram_user_id not in self._accounts._admin_ids
            and active_count + count > ent.max_concurrent_jobs
        ):
            raise QuotaExceededError(
                f"Job quota exceeded on {ent.plan_name} plan: {active_count} active + "
                f"{count} requested (max {ent.max_concurrent_jobs}). Upgrade via /upgrade."
            )

        creds = await self._accounts.get_decrypted_credentials(telegram_user_id, account_id)
        AlwaysFreePolicy.validate(shape_config, allow_paid=creds.allow_paid)

        if availability_domain:
            ads = [availability_domain]
        else:
            all_ads = await self._oci.list_availability_domains(creds)
            if not all_ads:
                raise OciError("No Availability Domains found for this region.")
            ads = ["AUTO_ALL"] * count

        resolved_image_id = image_id or await self._oci.find_latest_ubuntu_image(
            creds, shape_config.shape
        )
        if not resolved_image_id:
            raise OciError(f"No compatible Ubuntu image found for shape {shape_config.shape}.")

        resolved_subnet_id = subnet_id or await self._oci.ensure_public_subnet(creds)
        adv_json = self._serialize_advanced(advanced)

        created_jobs: List[HuntJob] = []
        for idx in range(count):
            ad = ads[idx % len(ads)]
            job = HuntJob(
                id=str(uuid.uuid4()),
                telegram_user_id=telegram_user_id,
                account_id=creds.account_id,
                shape=shape_config.shape,
                ocpus=shape_config.ocpus,
                memory_gb=shape_config.memory_gb,
                boot_volume_gb=shape_config.boot_volume_gb,
                availability_domain=ad,
                image_id=resolved_image_id,
                subnet_id=resolved_subnet_id,
                ssh_public_key=ssh_public_key.strip(),
                display_name=(
                    display_name_prefix if count == 1 else f"{display_name_prefix}-{idx + 1}"
                ),
                status=JobStatus.RUNNING,
                fault_domain=advanced.fault_domain if advanced else None,
                advanced_options_json=adv_json,
                min_retry_seconds=(
                    float(max(ent.min_hunt_interval_seconds, int(self._min_retry_seconds)))
                    if ent.min_hunt_interval_seconds > 0
                    else None
                ),
                max_retry_seconds=(
                    float(
                        max(ent.min_hunt_interval_seconds + 30, int(self._max_retry_seconds))
                    )
                    if ent.min_hunt_interval_seconds > 0
                    else None
                ),
            )
            await self._repo.create_job(job)
            self._spawn_worker(job)
            created_jobs.append(job)

        return created_jobs

    async def list_jobs(self, telegram_user_id: int) -> List[HuntJob]:
        """List all sniper jobs belonging to the calling Telegram user."""
        return await self._repo.list_jobs(telegram_user_id)


    async def get_job(self, telegram_user_id: int, job_id: str) -> HuntJob:
        """Fetch a single job belonging to the calling Telegram user."""
        job = await self._repo.get_job(telegram_user_id, job_id)
        if job is None:
            raise JobNotFoundError("Sniper job not found.")
        return job

    async def _stop_worker(self, job_id: str) -> None:
        """Cancel an active worker task and wait for it to exit before mutating/respawning."""
        task = self._tasks.get(job_id)
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if self._tasks.get(job_id) is task:
            self._tasks.pop(job_id, None)

    async def pause_job(self, telegram_user_id: int, job_id: str) -> HuntJob:
        """Pause an active sniper job without losing its attempt count or config."""
        job = await self.get_job(telegram_user_id, job_id)
        if job.status not in (JobStatus.RUNNING, JobStatus.PENDING):
            return job
        job.status = JobStatus.PAUSED
        await self._repo.update_job(job)
        await self._stop_worker(job_id)
        self._append_log(telegram_user_id, f"[||] Paused job '{job.display_name}'.", job.id)
        return job

    async def resume_job(self, telegram_user_id: int, job_id: str) -> HuntJob:
        """Resume a paused sniper job after verifying concurrent job quota."""
        job = await self.get_job(telegram_user_id, job_id)
        if job.status != JobStatus.PAUSED:
            return job
        user = await self._repo.get_user(telegram_user_id)
        if user is not None:
            ent = TierPolicy.for_user(
                user, is_superadmin=(telegram_user_id in self._accounts._admin_ids)
            )
            active_jobs = [
                j
                for j in await self._repo.list_jobs(telegram_user_id)
                if j.status == JobStatus.RUNNING and j.id != job.id
            ]
            if len(active_jobs) >= ent.max_concurrent_jobs:
                raise QuotaExceededError(
                    f"Concurrent job limit reached ({ent.max_concurrent_jobs} on {ent.plan_name})."
                )
        job.status = JobStatus.RUNNING
        await self._repo.update_job(job)
        self._spawn_worker(job)
        self._append_log(telegram_user_id, f"[>] Resumed job '{job.display_name}'.", job.id)
        return job

    async def update_job_config(
        self,
        telegram_user_id: int,
        job_id: str,
        *,
        display_name: Optional[str] = None,
        ocpus: Optional[float] = None,
        memory_gb: Optional[float] = None,
        availability_domain: Optional[str] = None,
        min_retry_seconds: Optional[float] = None,
        max_retry_seconds: Optional[float] = None,
        report_interval_seconds: Optional[float] = None,
    ) -> HuntJob:
        """Update live parameters on a job and restart its worker if currently running."""
        job = await self.get_job(telegram_user_id, job_id)
        if display_name is not None:
            cleaned = display_name.strip()
            if not cleaned or len(cleaned) > 48:
                raise ValueError("Instance name must be 1-48 characters.")
            job.display_name = cleaned

        if ocpus is not None or memory_gb is not None:
            new_ocpus = ocpus if ocpus is not None else job.ocpus
            new_mem = memory_gb if memory_gb is not None else job.memory_gb
            creds = await self._accounts.get_decrypted_credentials(
                telegram_user_id, job.account_id
            )
            AlwaysFreePolicy.validate(
                ShapeConfig(
                    shape=job.shape,
                    ocpus=new_ocpus,
                    memory_gb=new_mem,
                    boot_volume_gb=job.boot_volume_gb,
                ),
                allow_paid=creds.allow_paid,
            )
            job.ocpus = new_ocpus
            job.memory_gb = new_mem

        if availability_domain is not None:
            job.availability_domain = availability_domain.strip()

        if min_retry_seconds is not None and max_retry_seconds is not None:
            ent = await self._accounts.get_entitlements(telegram_user_id)
            if (
                ent.min_hunt_interval_seconds > 0
                and min_retry_seconds < ent.min_hunt_interval_seconds
            ):
                raise DomainError(
                    f"Your {ent.plan_name or ent.tier.value} plan requires a minimum hunt "
                    f"interval of {ent.min_hunt_interval_seconds}s."
                )
            if min_retry_seconds < 10 or max_retry_seconds < min_retry_seconds:
                raise ValueError("Retry interval must be >= 10s and max >= min.")
            job.min_retry_seconds = min_retry_seconds
            job.max_retry_seconds = max_retry_seconds

        if report_interval_seconds is not None:
            if report_interval_seconds < 0:
                raise ValueError("Report interval cannot be negative.")
            job.report_interval_seconds = report_interval_seconds

        await self._repo.update_job(job)
        if job.status == JobStatus.RUNNING:
            await self._stop_worker(job_id)
            fresh = await self._repo.get_job(telegram_user_id, job_id)
            if fresh is not None and fresh.status == JobStatus.RUNNING:
                self._spawn_worker(fresh)
        self._append_log(
            telegram_user_id, f"[*] Updated config for '{job.display_name}'.", job.id
        )
        return job


    async def restart_job(self, telegram_user_id: int, job_id: str) -> HuntJob:
        """Restart a sniper job from any non-succeeded state without needing cancel first."""
        job = await self.get_job(telegram_user_id, job_id)
        if job.status == JobStatus.SUCCEEDED:
            return job
        was_active = job.status in (JobStatus.RUNNING, JobStatus.PENDING)
        if was_active:
            await self._stop_worker(job_id)
        elif telegram_user_id not in self._accounts._admin_ids:
            ent = await self._accounts.get_entitlements(telegram_user_id)
            active = await self._repo.count_active_jobs(telegram_user_id)
            if active >= ent.max_concurrent_jobs:
                raise QuotaExceededError(
                    f"Job quota reached ({active}/{ent.max_concurrent_jobs}). "
                    "Pause or cancel another job first."
                )
        job.status = JobStatus.RUNNING
        job.attempts = 0
        job.last_error = None
        await self._repo.update_job(job)
        self._spawn_worker(job)
        self._append_log(telegram_user_id, f"[>>] Restarted job '{job.display_name}'.", job.id)
        return job

    async def delete_job(self, telegram_user_id: int, job_id: str) -> None:
        """Stop any active worker and permanently delete the job record."""
        await self._stop_worker(job_id)
        ok = await self._repo.delete_job(telegram_user_id, job_id)
        if not ok:
            raise JobNotFoundError("Sniper job not found.")
        self._append_log(telegram_user_id, f"[x] Deleted job {job_id[:8]}.")

    async def cancel_job(self, telegram_user_id: int, job_id: str) -> None:
        """Cancel an active sniper job scoped to the calling Telegram user."""
        jobs = await self._repo.list_jobs(telegram_user_id)
        target = next((j for j in jobs if j.id == job_id), None)
        if target is None:
            raise JobNotFoundError("Sniper job not found.")

        target.status = JobStatus.CANCELLED
        await self._repo.update_job(target)
        await self._stop_worker(job_id)

    async def shutdown(self) -> None:
        """Cancel all in-memory worker tasks gracefully during bot shutdown."""
        for task in list(self._tasks.values()):
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()

    def _spawn_worker(self, job: HuntJob) -> None:
        if job.id in self._tasks and not self._tasks[job.id].done():
            return
        task = asyncio.create_task(self._run_hunt_loop(job), name=f"hunt-{job.id[:8]}")
        self._tasks[job.id] = task


    async def _maybe_send_periodic_report(self, job: HuntJob) -> None:
        interval = (
            job.report_interval_seconds
            if job.report_interval_seconds is not None
            else self._report_interval_seconds
        )
        if interval <= 0:
            return
        now = time.monotonic()
        last = self._last_report_at.get(job.id, now)
        if now - last >= interval:
            self._last_report_at[job.id] = now
            try:
                await self._notify(
                    job.telegram_user_id,
                    f"OCI PERIODIC REPORT\n"
                    f"- Instance: {job.display_name} ({job.ocpus}C/{job.memory_gb}G)\n"
                    f"- Attempts: {job.attempts}\n"
                    f"- Status: {job.last_error or job.status.value}\n"
                    f"- 429 Rate Limits: {self._rate_limit_counts.get(job.id, 0)}",
                )
            except Exception as exc:
                logger.warning("Periodic report notify failed for %s: %s", job.id, exc)

    async def _run_hunt_loop(self, job: HuntJob) -> None:
        """Retry instance provisioning with jittered backoff until succeeded or stopped."""
        rate_limit_streak = 0
        self._started_at.setdefault(job.id, time.monotonic())
        self._last_report_at.setdefault(job.id, time.monotonic())
        advanced = self._deserialize_advanced(job.advanced_options_json)
        ad_pool: List[str] = []
        try:
            while True:
                latest = await self._repo.get_job(job.telegram_user_id, job.id)
                if latest is None or latest.status != JobStatus.RUNNING:
                    logger.info(
                        "Hunt worker %s stopping (status=%s).",
                        job.id,
                        latest.status.value if latest else "DELETED",
                    )
                    return
                job = latest
                job.attempts += 1
                try:
                    creds = await self._accounts.get_decrypted_credentials(
                        job.telegram_user_id, job.account_id
                    )
                    target_ad = job.availability_domain
                    if target_ad == "AUTO_ALL":
                        if not ad_pool:
                            ad_pool = await self._oci.list_availability_domains(creds)
                        if not ad_pool:
                            raise OciError("No Availability Domains found for this region.")
                        target_ad = ad_pool[(job.attempts - 1) % len(ad_pool)]
                    self._append_log(
                        job.telegram_user_id,
                        f"Attempt #{job.attempts} [{job.display_name} | {target_ad} | "
                        f"{job.ocpus}C/{job.memory_gb}G]: Sending launch request...",
                        job_id=job.id,
                    )
                    instance_id, public_ip = await self._oci.launch_instance(
                        creds,
                        availability_domain=target_ad,
                        shape=job.shape,
                        ocpus=job.ocpus,
                        memory_gb=job.memory_gb,
                        boot_volume_gb=job.boot_volume_gb,
                        image_id=job.image_id,
                        subnet_id=job.subnet_id,
                        ssh_public_key=job.ssh_public_key,
                        display_name=job.display_name,
                        advanced=advanced,
                    )
                    job.status = JobStatus.SUCCEEDED
                    job.instance_id = instance_id
                    job.public_ip = public_ip
                    job.last_error = None
                    await self._repo.update_job(job)
                    self._append_log(
                        job.telegram_user_id,
                        f"[+] Provisioned {job.display_name}! IP: {public_ip or 'N/A'}",
                        job_id=job.id,
                    )
                    await self._notify(
                        job.telegram_user_id,
                        f"Instance provisioned!\n"
                        f"Name: {job.display_name}\n"
                        f"Shape: {job.shape} ({job.ocpus} OCPU / {job.memory_gb} GB)\n"
                        f"Public IP: {public_ip or 'Assigning...'}\n"
                        f"Attempts: {job.attempts}",
                    )
                    return
                except OciCapacityError:
                    rate_limit_streak = 0
                    job.last_error = "Out of host capacity"
                    await self._repo.update_job(job)
                    u_obj = await self._repo.get_user(job.telegram_user_id)
                    plan_floor = (
                        float(
                        TierPolicy.for_user(
                            u_obj,
                            is_superadmin=(job.telegram_user_id in self._accounts._admin_ids),
                        ).min_hunt_interval_seconds
                    )
                        if u_obj is not None
                        else 0.0
                    )
                    min_s = max(plan_floor, job.min_retry_seconds or self._min_retry_seconds)
                    max_s = max(min_s, job.max_retry_seconds or self._max_retry_seconds)
                    delay = secrets.SystemRandom().uniform(min_s, max_s)
                    self._append_log(
                        job.telegram_user_id,
                        f"[-] Out of host capacity. Retrying in {int(delay)}s...",
                        job_id=job.id,
                    )
                    await self._maybe_send_periodic_report(job)
                    await asyncio.sleep(delay)
                except OciRateLimitError:
                    rate_limit_streak += 1
                    self._rate_limit_counts[job.id] += 1
                    job.last_error = "429 TooManyRequests (cooling down)"
                    await self._repo.update_job(job)
                    backoff = min(600.0, (2.0**rate_limit_streak) * 30.0)
                    sleep_for = backoff + secrets.SystemRandom().uniform(5.0, 20.0)
                    self._append_log(
                        job.telegram_user_id,
                        f"[!] API rate limit exceeded (429). Sleeping for {int(sleep_for)}s...",
                        job_id=job.id,
                    )
                    await asyncio.sleep(sleep_for)
                except (OciAuthError, AccountNotFoundError) as exc:
                    job.status = JobStatus.FAILED
                    job.last_error = str(exc)
                    await self._repo.update_job(job)
                    await self._notify(
                        job.telegram_user_id,
                        f"Hunt job '{job.display_name}' stopped due to auth/account error: {exc}",
                    )
                    return
                except OciError as exc:
                    err_text = str(exc)
                    is_permanent = any(
                        tok in err_text
                        for tok in (
                            "LimitExceeded",
                            "QuotaExceeded",
                            "NotAuthorizedOrNotFound",
                            "InvalidParameter",
                            "status': 400",
                            "status': 404",
                        )
                    )
                    job.last_error = err_text
                    if is_permanent:
                        job.status = JobStatus.FAILED
                        await self._repo.update_job(job)
                        await self._notify(
                            job.telegram_user_id,
                            f"❌ Hunt job '{job.display_name}' stopped: {err_text}",
                        )
                        return
                    await self._repo.update_job(job)
                    await asyncio.sleep(self._max_retry_seconds)
                except Exception as exc:
                    logger.warning(
                        "Hunt worker %s transient/network error (retrying): %s",
                        job.id,
                        exc,
                        exc_info=True,
                    )
                    job.last_error = f"Network/transient error: {exc}"
                    try:
                        await self._repo.update_job(job)
                    except Exception as db_exc:
                        logger.warning("Failed to persist error for %s: %s", job.id, db_exc)
                    u_obj = await self._repo.get_user(job.telegram_user_id)
                    plan_floor = (
                        float(
                        TierPolicy.for_user(
                            u_obj,
                            is_superadmin=(job.telegram_user_id in self._accounts._admin_ids),
                        ).min_hunt_interval_seconds
                    )
                        if u_obj is not None
                        else 0.0
                    )
                    min_s = max(plan_floor, job.min_retry_seconds or self._min_retry_seconds)
                    max_s = max(min_s, job.max_retry_seconds or self._max_retry_seconds)
                    delay = secrets.SystemRandom().uniform(min_s, max_s)
                    self._append_log(
                        job.telegram_user_id,
                        f"[!] Network/transient error: {exc}. Retrying in {int(delay)}s...",
                        job_id=job.id,
                    )
                    await asyncio.sleep(delay)
        except asyncio.CancelledError:
            logger.info("Hunt worker %s cancelled.", job.id)
            raise
        finally:
            cur = asyncio.current_task()
            if self._tasks.get(job.id) is cur:
                self._tasks.pop(job.id, None)


class InstanceEventWatcher:
    """Polls active OCI accounts for instance state changes and dispatches Telegram + webhooks."""

    def __init__(
        self,
        repo: SqliteRepository,
        accounts: AccountService,
        oci_client: OciClientAdapter,
        notifier: Optional[NotificationCallback] = None,
        webhook_url: str = "",
        webhook_secret: Optional[str] = None,
        poll_interval_seconds: float = 60.0,
    ) -> None:
        self._repo = repo
        self._accounts = accounts
        self._oci = oci_client
        self._notifier = notifier
        self._webhook_url = webhook_url
        self._webhook_secret = webhook_secret
        self._poll_interval = poll_interval_seconds
        self._last_states: Dict[str, str] = {}
        self._task: Optional[asyncio.Task[None]] = None

    def start(self) -> None:
        """Start the background lifecycle event watcher loop."""
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run_loop(), name="oci-event-watcher")

    async def stop(self) -> None:
        """Stop the background lifecycle event watcher."""
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def poll_once(self) -> int:
        """Run one poll cycle across active accounts and return count of emitted events."""
        events_emitted = 0
        active_accounts = await self._repo.list_all_active_accounts()
        for acc in active_accounts:
            try:
                creds = await self._accounts.get_decrypted_credentials(
                    acc.telegram_user_id, acc.id
                )
                instances = await self._oci.list_instances(creds)
            except Exception as exc:
                logger.warning("Event watcher failed for account %s: %s", acc.id, exc)
                continue

            for inst in instances:
                prev_state = self._last_states.get(inst.instance_id)
                self._last_states[inst.instance_id] = inst.lifecycle_state
                if prev_state is not None and prev_state != inst.lifecycle_state:
                    events_emitted += 1
                    await self._emit_state_change(
                        acc.telegram_user_id, inst, prev_state, inst.lifecycle_state
                    )
        return events_emitted

    async def _emit_state_change(
        self,
        telegram_user_id: int,
        inst: InstanceSummary,
        old_state: str,
        new_state: str,
    ) -> None:
        if self._notifier is not None:
            try:
                await self._notifier(
                    telegram_user_id,
                    f"OCI Lifecycle Event: {inst.display_name}\n"
                    f"State changed: {old_state} -> {new_state}\n"
                    f"IP: {inst.public_ip or 'N/A'}",
                )
            except Exception as exc:
                logger.warning("Watcher notifier failed (%s): %s", telegram_user_id, exc)
        if self._webhook_url:
            payload = json.dumps(
                {
                    "event": "oci.instance.state_change",
                    "telegram_user_id": telegram_user_id,
                    "instance_id": inst.instance_id,
                    "display_name": inst.display_name,
                    "old_state": old_state,
                    "new_state": new_state,
                    "public_ip": inst.public_ip,
                }
            ).encode("utf-8")
            try:
                await self._send_webhook_async(payload)
            except Exception as exc:
                logger.warning("Event watcher webhook failed: %s", exc)

    async def _send_webhook_async(self, payload: bytes) -> None:
        safe_url = await async_validate_public_http_url(self._webhook_url)
        if not safe_url:
            return
        headers = {"Content-Type": "application/json"}
        if self._webhook_secret:
            sig = hmac.new(
                self._webhook_secret.encode("utf-8"), payload, hashlib.sha256
            ).hexdigest()
            headers["X-OCI-Bot-Signature"] = f"sha256={sig}"
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(safe_url, content=payload, headers=headers)
            resp.raise_for_status()

    async def _run_loop(self) -> None:
        while True:
            try:
                await self.poll_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Event watcher loop error (continuing): %s", exc)
            await asyncio.sleep(self._poll_interval)


class AccountHealthMonitor:
    """Periodic background health checker for linked OCI accounts with cooldown alerts."""

    def __init__(
        self,
        repo: SqliteRepository,
        accounts: AccountService,
        notifier: Optional[NotificationCallback] = None,
        admin_ids: Optional[frozenset[int]] = None,
        check_interval_seconds: float = 21600.0,
    ) -> None:
        self._repo = repo
        self._accounts = accounts
        self._notifier = notifier
        self._admin_ids = admin_ids or frozenset()
        self._interval = max(300.0, check_interval_seconds)
        self._task: Optional[asyncio.Task[None]] = None
        self._last_alert: Dict[str, float] = {}
        self._last_results: Dict[str, AccountHealthResult] = {}

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name="account-health-monitor")

    async def stop(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    def get_cached_result(self, account_id: str) -> Optional[AccountHealthResult]:
        return self._last_results.get(account_id)

    async def run_once(self) -> List[AccountHealthResult]:
        accounts = await self._repo.list_all_accounts()
        results: List[AccountHealthResult] = []
        now_mono = time.monotonic()
        for acc in accounts:
            res = await self._accounts.check_account_health(acc.telegram_user_id, acc.id)
            self._last_results[acc.id] = res
            results.append(res)
            if not res.healthy:
                last_t = self._last_alert.get(acc.id)
                if (
                    last_t is None or now_mono - last_t >= self._interval
                ) and self._notifier is not None:
                    self._last_alert[acc.id] = now_mono
                    msg = (
                        f"⚠️ OCI Account Health Alert\n"
                        f"• Profile: {res.profile_name} ({res.region})\n"
                        f"• Owner ID: {res.telegram_user_id}\n"
                        f"• Error: {res.status_message}"
                    )
                    await self._notifier(acc.telegram_user_id, msg)
                    for aid in self._admin_ids:
                        if aid != acc.telegram_user_id:
                            await self._notifier(aid, msg)
        return results

    async def _loop(self) -> None:
        await asyncio.sleep(60.0)
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logging.getLogger(__name__).warning("AccountHealthMonitor error: %s", exc)
            await asyncio.sleep(self._interval)


class VmScheduleService:
    """Manages and executes daily scheduled START/STOP/SOFTSTOP actions on OCI instances."""

    def __init__(
        self,
        repo: SqliteRepository,
        accounts: AccountService,
        oci_client: OciClientAdapter,
        notifier: Optional[NotificationCallback] = None,
        log_timezone: str = "Asia/Ho_Chi_Minh",
    ) -> None:
        self._repo = repo
        self._accounts = accounts
        self._oci = oci_client
        self._notifier = notifier
        self.set_timezone(log_timezone)
        self._task: Optional[asyncio.Task[None]] = None

    def set_timezone(self, tz_name: str) -> None:
        try:
            self._tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            self._tz = timezone.utc  # type: ignore[assignment]

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name="vm-schedule-runner")

    async def stop(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def create_schedule(
        self,
        telegram_user_id: int,
        account_id: str,
        instance_id: str,
        instance_name: str,
        action: InstanceAction,
        time_hhmm: str,
    ) -> VmSchedule:
        """Validate HH:MM format and persist a new daily VM power schedule."""
        parts = time_hhmm.strip().split(":")
        if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
            raise DomainError("Time must be in HH:MM 24-hour format (e.g., 08:30 or 23:00).")
        hh, mm = int(parts[0]), int(parts[1])
        if not (0 <= hh <= 23 and 0 <= mm <= 59):
            raise DomainError("Hour must be 00–23 and minute 00–59.")
        norm_time = f"{hh:02d}:{mm:02d}"
        sched = VmSchedule(
            id=uuid.uuid4().hex[:12],
            telegram_user_id=telegram_user_id,
            account_id=account_id,
            instance_id=instance_id,
            instance_name=instance_name,
            action=action,
            time_hhmm=norm_time,
            enabled=True,
            created_at=datetime.now(timezone.utc),
        )
        return await self._repo.create_vm_schedule(sched)

    async def list_schedules(
        self, telegram_user_id: int, instance_id: Optional[str] = None
    ) -> List[VmSchedule]:
        return await self._repo.list_vm_schedules(telegram_user_id, instance_id=instance_id)

    async def toggle_schedule(
        self, telegram_user_id: int, schedule_id: str
    ) -> Optional[VmSchedule]:
        return await self._repo.toggle_vm_schedule(telegram_user_id, schedule_id)

    async def delete_schedule(self, telegram_user_id: int, schedule_id: str) -> bool:
        return await self._repo.delete_vm_schedule(telegram_user_id, schedule_id)

    async def run_due_schedules(self, now: Optional[datetime] = None) -> int:
        """Execute all enabled schedules matching current HH:MM that have not run today."""
        ref = (now or datetime.now(timezone.utc)).astimezone(self._tz)
        cur_hhmm = ref.strftime("%H:%M")
        cur_date = ref.strftime("%Y-%m-%d")
        schedules = await self._repo.list_enabled_vm_schedules()
        executed = 0
        for s in schedules:
            if s.time_hhmm != cur_hhmm or s.last_run_date == cur_date:
                continue
            await self._repo.mark_vm_schedule_ran(s.id, cur_date)
            try:
                creds = await self._accounts.get_decrypted_credentials(
                    s.telegram_user_id, s.account_id
                )
                await self._oci.perform_instance_action(creds, s.instance_id, s.action)
                executed += 1
                if self._notifier is not None:
                    await self._notifier(
                        s.telegram_user_id,
                        f"⏰ Scheduled {s.action.value} ran for "
                        f"{s.instance_name} at {cur_hhmm}.",
                    )
            except Exception as exc:
                if self._notifier is not None:
                    await self._notifier(
                        s.telegram_user_id,
                        f"⚠️ Scheduled {s.action.value} failed for {s.instance_name}: {exc}",
                    )
        return executed

    async def _loop(self) -> None:
        while True:
            try:
                await self.run_due_schedules()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logging.getLogger(__name__).warning("VmScheduleService error: %s", exc)
            await asyncio.sleep(30.0)


class VmOverloadMonitor:
    """Periodic background monitor alerting VM owners when CPU or Memory exceeds thresholds."""

    def __init__(
        self,
        repo: SqliteRepository,
        accounts: AccountService,
        oci_client: OciClientAdapter,
        notifier: Optional[NotificationCallback] = None,
        cpu_threshold: float = 75.0,
        mem_threshold: float = 75.0,
        check_interval_seconds: float = 900.0,
        cooldown_seconds: float = 3600.0,
    ) -> None:
        self._repo = repo
        self._accounts = accounts
        self._oci = oci_client
        self._notifier = notifier
        self._cpu_threshold = cpu_threshold
        self._mem_threshold = mem_threshold
        self._interval = max(60.0, check_interval_seconds)
        self._cooldown = max(300.0, cooldown_seconds)
        self._task: Optional[asyncio.Task[None]] = None
        self._last_alert: Dict[str, float] = {}

    def set_thresholds(self, cpu_threshold: float, mem_threshold: float) -> None:
        self._cpu_threshold = cpu_threshold
        self._mem_threshold = mem_threshold

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name="vm-overload-monitor")

    async def stop(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def run_once(self) -> int:
        accounts = await self._repo.list_all_accounts()
        alerts_sent = 0
        now_mono = time.monotonic()
        for acc in accounts:
            user = await self._repo.get_user(acc.telegram_user_id)
            if user is None or TierPolicy.for_user(
                user, is_superadmin=(user.telegram_user_id in self._accounts._admin_ids)
            ).tier == UserTier.FREE:
                continue
            try:
                creds = await self._accounts.get_decrypted_credentials(
                    acc.telegram_user_id, acc.id
                )
                instances = await self._oci.list_instances(creds)
            except Exception as exc:
                logging.getLogger(__name__).debug("VmOverloadMonitor list skipped: %s", exc)
                continue
            for inst in instances:
                if inst.lifecycle_state != "RUNNING":
                    continue
                try:
                    perf = await self._oci.get_instance_performance(
                        creds,
                        inst.instance_id,
                        inst.compartment_id,
                        window_minutes=15,
                        window_label="15m",
                    )
                except Exception as exc:
                    logging.getLogger(__name__).debug("VmOverloadMonitor perf skipped: %s", exc)
                    continue
                breaches: List[str] = []
                if perf.cpu_avg is not None and perf.cpu_avg >= self._cpu_threshold:
                    breaches.append(
                        f"CPU {perf.cpu_avg:.1f}% (≥ {self._cpu_threshold:.0f}%)"
                    )
                if perf.memory_avg is not None and perf.memory_avg >= self._mem_threshold:
                    breaches.append(
                        f"RAM {perf.memory_avg:.1f}% (≥ {self._mem_threshold:.0f}%)"
                    )
                if not breaches:
                    continue
                last_t = self._last_alert.get(inst.instance_id)
                if (
                    last_t is None or now_mono - last_t >= self._cooldown
                ) and self._notifier is not None:
                    self._last_alert[inst.instance_id] = now_mono
                    alerts_sent += 1
                    await self._notifier(
                        acc.telegram_user_id,
                        f"🔥 VM Overload Alert\n"
                        f"• Instance: {inst.display_name}\n"
                        f"• Profile: {acc.profile_name} ({acc.region})\n"
                        f"• Metrics (15m avg): {', '.join(breaches)}",
                    )
        return alerts_sent

    async def _loop(self) -> None:
        await asyncio.sleep(120.0)
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logging.getLogger(__name__).warning("VmOverloadMonitor error: %s", exc)
            await asyncio.sleep(self._interval)
