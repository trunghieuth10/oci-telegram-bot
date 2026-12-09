"""Async SQLite repository enforcing strict per-tenant data isolation."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiosqlite

from oci_bot.domain.models import (
    AuditLogEntry,
    AuthMode,
    BackupTarget,
    HuntJob,
    HuntTemplate,
    InstanceAction,
    JobStatus,
    OciAccount,
    PlanConfig,
    SshKeyRecord,
    User,
    UserRole,
    UserTier,
    VmSchedule,
)


class SqliteRepository:
    """Asynchronous persistence layer scoped by telegram_user_id."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None
        self._write_lock = asyncio.Lock()

    async def initialize(self) -> None:
        """Open the SQLite connection and ensure tables exist."""
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self._db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA foreign_keys = ON;")
        await self._conn.execute("PRAGMA busy_timeout = 5000;")
        if self._db_path != ":memory:":
            await self._conn.execute("PRAGMA journal_mode = WAL;")
            await self._conn.execute("PRAGMA synchronous = NORMAL;")
        await self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                telegram_user_id INTEGER PRIMARY KEY,
                username TEXT,
                is_admin INTEGER NOT NULL DEFAULT 0,
                role TEXT NOT NULL DEFAULT 'USER',
                max_accounts INTEGER NOT NULL DEFAULT 1,
                max_concurrent_jobs INTEGER NOT NULL DEFAULT 1,
                tier TEXT NOT NULL DEFAULT 'FREE',
                tier_expires_at TEXT,
                is_banned INTEGER NOT NULL DEFAULT 0,
                vault_salt BLOB,
                vault_verifier BLOB,
                vault_verifier_nonce BLOB,
                timezone_name TEXT NOT NULL DEFAULT 'Asia/Ho_Chi_Minh',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS oci_accounts (
                id TEXT PRIMARY KEY,
                telegram_user_id INTEGER NOT NULL,
                profile_name TEXT NOT NULL,
                tenancy_ocid TEXT NOT NULL,
                user_ocid TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                region TEXT NOT NULL,
                encrypted_private_key BLOB NOT NULL,
                key_nonce BLOB NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 0,
                allow_paid INTEGER NOT NULL DEFAULT 0,
                auth_mode TEXT NOT NULL DEFAULT 'api_key',
                compartment_ocid TEXT,
                created_at TEXT NOT NULL,
                UNIQUE (telegram_user_id, profile_name),
                FOREIGN KEY (telegram_user_id) REFERENCES users(telegram_user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS hunt_jobs (
                id TEXT PRIMARY KEY,
                telegram_user_id INTEGER NOT NULL,
                account_id TEXT NOT NULL,
                shape TEXT NOT NULL,
                ocpus REAL NOT NULL,
                memory_gb REAL NOT NULL,
                boot_volume_gb INTEGER NOT NULL,
                availability_domain TEXT NOT NULL,
                image_id TEXT NOT NULL,
                subnet_id TEXT NOT NULL,
                ssh_public_key TEXT NOT NULL,
                display_name TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                instance_id TEXT,
                public_ip TEXT,
                fault_domain TEXT,
                advanced_options_json TEXT,
                min_retry_seconds REAL,
                max_retry_seconds REAL,
                report_interval_seconds REAL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (account_id) REFERENCES oci_accounts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ssh_keys (
                id TEXT PRIMARY KEY,
                telegram_user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                key_type TEXT NOT NULL,
                public_key TEXT NOT NULL,
                encrypted_private_key BLOB,
                key_nonce BLOB,
                fingerprint TEXT NOT NULL,
                is_passphrase_protected INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE (telegram_user_id, name),
                FOREIGN KEY (telegram_user_id) REFERENCES users(telegram_user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                plain_value TEXT,
                encrypted_value BLOB,
                nonce BLOB,
                is_secret INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS plans (
                name TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                max_accounts INTEGER NOT NULL,
                max_concurrent_jobs INTEGER NOT NULL,
                allow_ssh_terminal INTEGER NOT NULL DEFAULT 0,
                allow_key_vault INTEGER NOT NULL DEFAULT 0,
                min_hunt_interval_seconds INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                is_system INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS backup_targets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                endpoint_url TEXT NOT NULL,
                bucket TEXT NOT NULL,
                region TEXT NOT NULL,
                prefix TEXT NOT NULL,
                access_key_id TEXT NOT NULL,
                encrypted_secret_key BLOB NOT NULL,
                secret_nonce BLOB NOT NULL,
                retention_days INTEGER NOT NULL DEFAULT 30,
                keep_last_n INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_hash TEXT,
                last_backup_at TEXT,
                last_status TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vm_schedules (
                id TEXT PRIMARY KEY,
                telegram_user_id INTEGER NOT NULL,
                account_id TEXT NOT NULL,
                instance_id TEXT NOT NULL,
                instance_name TEXT NOT NULL,
                action TEXT NOT NULL,
                time_hhmm TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_run_date TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (telegram_user_id) REFERENCES users (telegram_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_vm_schedules_user
                ON vm_schedules (telegram_user_id);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_user_id INTEGER NOT NULL,
                actor_username TEXT,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_logs_created
                ON audit_logs (created_at DESC);

            CREATE TABLE IF NOT EXISTS hunt_templates (
                id TEXT PRIMARY KEY,
                telegram_user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                account_id TEXT NOT NULL,
                shape TEXT NOT NULL,
                ocpus REAL NOT NULL,
                memory_gb REAL NOT NULL,
                boot_volume_gb INTEGER NOT NULL,
                availability_domain TEXT NOT NULL,
                image_id TEXT NOT NULL,
                subnet_id TEXT NOT NULL,
                display_name_prefix TEXT NOT NULL,
                cloud_init_script TEXT,
                ssh_public_key TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (telegram_user_id) REFERENCES users (telegram_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_hunt_templates_user
                ON hunt_templates (telegram_user_id);

            CREATE TABLE IF NOT EXISTS panel_messages (
                chat_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                panel_key TEXT NOT NULL,
                message_id INTEGER NOT NULL,
                PRIMARY KEY (chat_id, user_id, panel_key)
            );

            CREATE TABLE IF NOT EXISTS fsm_states (
                bot_id INTEGER NOT NULL,
                chat_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                destiny TEXT NOT NULL,
                state TEXT,
                data_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (bot_id, chat_id, user_id, destiny)
            );

            CREATE TABLE IF NOT EXISTS ssh_known_hosts (
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (host, port)
            );
            """
        )
        await self._conn.commit()
        await self._ensure_migrations()
        await self._seed_default_plans()

    async def _ensure_migrations(self) -> None:
        """Apply idempotent column migrations for existing SQLite databases."""
        async with self.conn.execute("PRAGMA table_info(users)") as u_cursor:
            u_cols = {row["name"] for row in await u_cursor.fetchall()}
        for col_name, col_def in (
            ("role", "TEXT NOT NULL DEFAULT 'USER'"),
            ("timezone_name", "TEXT NOT NULL DEFAULT 'Asia/Ho_Chi_Minh'"),
            ("tier", "TEXT NOT NULL DEFAULT 'FREE'"),
            ("tier_expires_at", "TEXT"),
            ("is_banned", "INTEGER NOT NULL DEFAULT 0"),
            ("vault_salt", "BLOB"),
            ("vault_verifier", "BLOB"),
            ("vault_verifier_nonce", "BLOB"),
        ):
            if col_name not in u_cols:
                await self.conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")
        async with self.conn.execute("PRAGMA table_info(oci_accounts)") as a_cursor:
            a_cols = {row["name"] for row in await a_cursor.fetchall()}
        if "compartment_ocid" not in a_cols:
            await self.conn.execute("ALTER TABLE oci_accounts ADD COLUMN compartment_ocid TEXT")
        async with self.conn.execute("PRAGMA table_info(ssh_keys)") as k_cursor:
            k_cols = {row["name"] for row in await k_cursor.fetchall()}
        if "is_passphrase_protected" not in k_cols:
            await self.conn.execute(
                "ALTER TABLE ssh_keys ADD COLUMN is_passphrase_protected INTEGER NOT NULL DEFAULT 0"
            )
        async with self.conn.execute("PRAGMA table_info(hunt_jobs)") as cursor:
            cols = {row["name"] for row in await cursor.fetchall()}
        for col_name, col_type in (
            ("fault_domain", "TEXT"),
            ("advanced_options_json", "TEXT"),
            ("min_retry_seconds", "REAL"),
            ("max_retry_seconds", "REAL"),
            ("report_interval_seconds", "REAL"),
        ):
            if col_name not in cols:
                await self.conn.execute(f"ALTER TABLE hunt_jobs ADD COLUMN {col_name} {col_type}")
        async with self.conn.execute("PRAGMA table_info(plans)") as p_cursor:
            p_cols = {row["name"] for row in await p_cursor.fetchall()}
        if "min_hunt_interval_seconds" not in p_cols:
            await self.conn.execute(
                "ALTER TABLE plans ADD COLUMN min_hunt_interval_seconds INTEGER NOT NULL DEFAULT 0"
            )
            await self.conn.execute(
                "UPDATE plans SET min_hunt_interval_seconds = 300 WHERE name = 'FREE'"
            )
        async with self.conn.execute("PRAGMA table_info(backup_targets)") as bt_cursor:
            bt_cols = {row["name"] for row in await bt_cursor.fetchall()}
        if "keep_last_n" not in bt_cols:
            await self.conn.execute(
                "ALTER TABLE backup_targets ADD COLUMN keep_last_n INTEGER NOT NULL DEFAULT 0"
            )
        await self.conn.execute("PRAGMA user_version = 2;")
        await self.conn.commit()

    async def close(self) -> None:
        """Close the database connection cleanly."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Repository has not been initialized.")
        return self._conn

    async def upsert_user(self, user: User) -> User:
        """Insert or update a Telegram user record."""
        await self.conn.execute(
            """
            INSERT INTO users (
                telegram_user_id, username, is_admin, role, max_accounts,
                max_concurrent_jobs, tier, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(telegram_user_id) DO UPDATE SET
                username = COALESCE(excluded.username, users.username),
                is_admin = CASE
                    WHEN excluded.is_admin = 1 OR users.role = 'ADMIN' THEN 1
                    ELSE users.is_admin
                END,
                role = CASE
                    WHEN excluded.role = 'ADMIN' THEN 'ADMIN'
                    ELSE users.role
                END
            """,
            (
                user.telegram_user_id,
                user.username,
                int(user.is_admin or user.role == UserRole.ADMIN),
                user.role.value,
                user.max_accounts,
                user.max_concurrent_jobs,
                user.tier.value,
                user.created_at,
            ),
        )
        await self.conn.commit()
        return await self.get_user(user.telegram_user_id)  # type: ignore[return-value]


    async def update_user_timezone(self, telegram_user_id: int, timezone_name: str) -> None:
        """Persist a user's preferred IANA timezone."""
        await self.conn.execute(
            "UPDATE users SET timezone_name = ? WHERE telegram_user_id = ?",
            (timezone_name, telegram_user_id),
        )
        await self.conn.commit()

    async def get_user(self, telegram_user_id: int) -> Optional[User]:
        """Fetch a user by Telegram ID."""
        async with self.conn.execute(
            "SELECT * FROM users WHERE telegram_user_id = ?", (telegram_user_id,)
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return self._row_to_user(row)

    @staticmethod
    def _row_to_user(row: aiosqlite.Row) -> User:
        raw_role = row["role"] if "role" in row.keys() and row["role"] else "USER"
        role = (
            UserRole.ADMIN
            if (bool(row["is_admin"]) and raw_role == "USER")
            else UserRole(raw_role)
        )
        return User(
            telegram_user_id=row["telegram_user_id"],
            username=row["username"],
            is_admin=bool(row["is_admin"]) or role == UserRole.ADMIN,
            role=role,
            max_accounts=row["max_accounts"],
            max_concurrent_jobs=row["max_concurrent_jobs"],
            tier=(
                UserTier(row["tier"])
                if row["tier"] in ("FREE", "PRO", "VIP")
                else UserTier.VIP
            ),
            plan_name=str(row["tier"]),
            tier_expires_at=row["tier_expires_at"],
            is_banned=bool(row["is_banned"]),
            vault_salt=row["vault_salt"],
            vault_verifier=row["vault_verifier"],
            vault_verifier_nonce=row["vault_verifier_nonce"],
            timezone_name=row["timezone_name"],
            created_at=row["created_at"],
        )

    async def search_users(self, query: str, limit: int = 50) -> List[User]:
        """Search users by one or more IDs or @usernames (comma/space separated)."""
        raw_terms = [
            tok.strip().lstrip("@").lower()
            for tok in query.replace(",", " ").split()
            if tok.strip().lstrip("@")
        ][:20]
        if not raw_terms:
            return []
        async with self.conn.execute(
            "SELECT * FROM users ORDER BY created_at DESC LIMIT 1000"
        ) as cursor:
            rows = await cursor.fetchall()
        matched: List[User] = []
        for row in rows:
            u = self._row_to_user(row)
            uname = (u.username or "").lower()
            uid_str = str(u.telegram_user_id)
            if any(term in uname or term in uid_str for term in raw_terms):
                matched.append(u)
                if len(matched) >= limit:
                    break
        return matched

    async def list_users(self, limit: int = 50) -> List[User]:
        """List registered Telegram users for admin management."""
        async with self.conn.execute(
            "SELECT * FROM users ORDER BY created_at DESC LIMIT ?", (limit,)
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_user(row) for row in rows]

    async def _seed_default_plans(self) -> None:
        defaults = (
            ("FREE", "🆓 FREE", 1, 1, 0, 0, 300, "1 OCI Account · 1 Job · Min 300s", 1),
            ("PRO", "🚀 PRO", 5, 3, 1, 1, 0, "5 OCI Accounts · 3 Jobs · SSH & Vault", 1),
            ("VIP", "👑 VIP", 15, 5, 1, 1, 0, "15 OCI Accounts · 5 Jobs · SSH & Vault", 1),
            (
                "UNLIMITED",
                "♾️ UNLIMITED",
                9999,
                9999,
                1,
                1,
                0,
                "Unlimited OCI Accounts & Jobs · Full Speed",
                1,
            ),
        )
        for row in defaults:
            await self.conn.execute(
                """
                INSERT OR IGNORE INTO plans (
                    name, display_name, max_accounts, max_concurrent_jobs,
                    allow_ssh_terminal, allow_key_vault, min_hunt_interval_seconds,
                    description, is_system
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                row,
            )
        await self.conn.commit()

    async def list_plans(self) -> List[PlanConfig]:
        """List all configured subscription plans."""
        async with self.conn.execute(
            "SELECT * FROM plans ORDER BY is_system DESC, max_accounts ASC, name ASC"
        ) as cursor:
            rows = await cursor.fetchall()
        return [
            PlanConfig(
                name=str(r["name"]),
                display_name=str(r["display_name"]),
                max_accounts=int(r["max_accounts"]),
                max_concurrent_jobs=int(r["max_concurrent_jobs"]),
                allow_ssh_terminal=bool(r["allow_ssh_terminal"]),
                allow_key_vault=bool(r["allow_key_vault"]),
                min_hunt_interval_seconds=int(r["min_hunt_interval_seconds"] or 0),
                description=str(r["description"] or ""),
                is_system=bool(r["is_system"]),
            )
            for r in rows
        ]

    async def get_plan(self, name: str) -> Optional[PlanConfig]:
        """Fetch a single plan by name."""
        async with self.conn.execute(
            "SELECT * FROM plans WHERE name = ?", (name.strip().upper(),)
        ) as cursor:
            r = await cursor.fetchone()
        if r is None:
            return None
        return PlanConfig(
            name=str(r["name"]),
            display_name=str(r["display_name"]),
            max_accounts=int(r["max_accounts"]),
            max_concurrent_jobs=int(r["max_concurrent_jobs"]),
            allow_ssh_terminal=bool(r["allow_ssh_terminal"]),
            allow_key_vault=bool(r["allow_key_vault"]),
            min_hunt_interval_seconds=int(r["min_hunt_interval_seconds"] or 0),
            description=str(r["description"] or ""),
            is_system=bool(r["is_system"]),
        )

    async def upsert_plan(self, plan: PlanConfig) -> None:
        """Create or update a subscription plan and sync quotas to users on that plan."""
        key = plan.name.strip().upper()
        await self.conn.execute(
            """
            INSERT INTO plans (
                name, display_name, max_accounts, max_concurrent_jobs,
                allow_ssh_terminal, allow_key_vault, min_hunt_interval_seconds,
                description, is_system
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                display_name = excluded.display_name,
                max_accounts = excluded.max_accounts,
                max_concurrent_jobs = excluded.max_concurrent_jobs,
                allow_ssh_terminal = excluded.allow_ssh_terminal,
                allow_key_vault = excluded.allow_key_vault,
                min_hunt_interval_seconds = excluded.min_hunt_interval_seconds,
                description = excluded.description
            """,
            (
                key,
                plan.display_name.strip(),
                max(1, plan.max_accounts),
                max(1, plan.max_concurrent_jobs),
                int(plan.allow_ssh_terminal),
                int(plan.allow_key_vault),
                max(0, plan.min_hunt_interval_seconds),
                plan.description.strip(),
                int(plan.is_system),
            ),
        )
        await self.conn.execute(
            "UPDATE users SET max_accounts = ?, max_concurrent_jobs = ? WHERE tier = ?",
            (max(1, plan.max_accounts), max(1, plan.max_concurrent_jobs), key),
        )
        await self.conn.commit()

    async def delete_plan(self, name: str) -> bool:
        """Delete a plan (except FREE) and revert affected users to FREE."""
        key = name.strip().upper()
        if key in ("FREE", "UNLIMITED"):
            return False
        free_plan = await self.get_plan("FREE")
        f_acc = free_plan.max_accounts if free_plan else 1
        f_jobs = free_plan.max_concurrent_jobs if free_plan else 1
        await self.conn.execute(
            "UPDATE users SET tier = 'FREE', tier_expires_at = NULL, "
            "max_accounts = ?, max_concurrent_jobs = ? WHERE tier = ?",
            (f_acc, f_jobs, key),
        )
        cur = await self.conn.execute("DELETE FROM plans WHERE name = ?", (key,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def update_user_plan(
        self,
        telegram_user_id: int,
        plan_name: str,
        expires_at: Optional[str],
        max_accounts: int,
        max_concurrent_jobs: int,
    ) -> None:
        """Assign any built-in or custom plan name and quotas to a user."""
        await self.conn.execute(
            """
            UPDATE users
            SET tier = ?, tier_expires_at = ?, max_accounts = ?, max_concurrent_jobs = ?
            WHERE telegram_user_id = ?
            """,
            (plan_name.upper(), expires_at, max_accounts, max_concurrent_jobs, telegram_user_id),
        )
        await self.conn.commit()

    async def update_user_tier(
        self,
        telegram_user_id: int,
        tier: UserTier,
        expires_at: Optional[str],
        max_accounts: int,
        max_concurrent_jobs: int,
    ) -> None:
        """Update a user's subscription tier and resource quotas."""
        await self.conn.execute(
            """
            UPDATE users
            SET tier = ?, tier_expires_at = ?, max_accounts = ?, max_concurrent_jobs = ?
            WHERE telegram_user_id = ?
            """,
            (tier.value, expires_at, max_accounts, max_concurrent_jobs, telegram_user_id),
        )
        await self.conn.commit()

    async def set_user_role(self, telegram_user_id: int, role: UserRole) -> None:
        """Promote or demote a Telegram user's role (USER / MODERATOR / ADMIN)."""
        is_adm = 1 if role == UserRole.ADMIN else 0
        await self.conn.execute(
            "UPDATE users SET role = ?, is_admin = ? WHERE telegram_user_id = ?",
            (role.value, is_adm, telegram_user_id),
        )
        await self.conn.commit()

    async def list_staff_users(self) -> List[User]:
        """Return all users with ADMIN or MODERATOR privileges."""
        async with self.conn.execute(
            "SELECT * FROM users WHERE is_admin = 1 OR role IN ('ADMIN', 'MODERATOR')"
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_user(row) for row in rows]

    async def delete_user(self, telegram_user_id: int) -> bool:
        """Delete a user and all associated records atomically."""
        async with self._write_lock:
            await self.conn.execute(
                "DELETE FROM hunt_jobs WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.execute(
                "DELETE FROM vm_schedules WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.execute(
                "DELETE FROM hunt_templates WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.execute(
                "DELETE FROM panel_messages WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.execute(
                "DELETE FROM ssh_keys WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.execute(
                "DELETE FROM oci_accounts WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.execute(
                "DELETE FROM fsm_states WHERE key LIKE ?", (f"%:{telegram_user_id}:%",)
            )
            await self.conn.execute(
                "DELETE FROM ssh_known_hosts WHERE host LIKE ?", (f"{telegram_user_id}:%",)
            )
            cur = await self.conn.execute(
                "DELETE FROM users WHERE telegram_user_id = ?", (telegram_user_id,)
            )
            await self.conn.commit()
            return cur.rowcount > 0

    async def set_user_banned(self, telegram_user_id: int, is_banned: bool) -> None:
        """Ban or unban a Telegram user."""
        await self.conn.execute(
            "UPDATE users SET is_banned = ? WHERE telegram_user_id = ?",
            (int(is_banned), telegram_user_id),
        )
        await self.conn.commit()

    async def set_user_vault_passphrase(
        self,
        telegram_user_id: int,
        salt: Optional[bytes],
        verifier: Optional[bytes],
        nonce: Optional[bytes],
    ) -> None:
        """Persist or clear a user's PBKDF2 salt and AES-GCM verifier."""
        await self.conn.execute(
            """
            UPDATE users
            SET vault_salt = ?, vault_verifier = ?, vault_verifier_nonce = ?
            WHERE telegram_user_id = ?
            """,
            (salt, verifier, nonce, telegram_user_id),
        )
        await self.conn.commit()

    async def add_account(self, account: OciAccount) -> None:
        """Persist an encrypted OCI account profile."""
        if account.is_active:
            await self.conn.execute(
                "UPDATE oci_accounts SET is_active = 0 WHERE telegram_user_id = ?",
                (account.telegram_user_id,),
            )
        await self.conn.execute(
            """
            INSERT INTO oci_accounts (
                id, telegram_user_id, profile_name, tenancy_ocid, user_ocid,
                fingerprint, region, encrypted_private_key, key_nonce,
                is_active, allow_paid, auth_mode, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                account.id,
                account.telegram_user_id,
                account.profile_name,
                account.tenancy_ocid,
                account.user_ocid,
                account.fingerprint,
                account.region,
                account.encrypted_private_key,
                account.key_nonce,
                int(account.is_active),
                int(account.allow_paid),
                account.auth_mode.value,
                account.created_at,
            ),
        )
        await self.conn.commit()

    async def list_accounts(self, telegram_user_id: int) -> List[OciAccount]:
        """List all OCI accounts belonging to the given Telegram user."""
        async with self.conn.execute(
            "SELECT * FROM oci_accounts WHERE telegram_user_id = ? ORDER BY created_at ASC",
            (telegram_user_id,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_account(row) for row in rows]

    async def get_account(self, telegram_user_id: int, account_id: str) -> Optional[OciAccount]:
        """Retrieve a specific OCI account scoped to its owning tenant."""
        async with self.conn.execute(
            "SELECT * FROM oci_accounts WHERE id = ? AND telegram_user_id = ?",
            (account_id, telegram_user_id),
        ) as cursor:
            row = await cursor.fetchone()
        return self._row_to_account(row) if row is not None else None

    async def get_active_account(self, telegram_user_id: int) -> Optional[OciAccount]:
        """Retrieve the currently active OCI profile for a Telegram user."""
        async with self.conn.execute(
            "SELECT * FROM oci_accounts WHERE telegram_user_id = ? AND is_active = 1 LIMIT 1",
            (telegram_user_id,),
        ) as cursor:
            row = await cursor.fetchone()
        return self._row_to_account(row) if row is not None else None

    async def set_active_account(self, telegram_user_id: int, account_id: str) -> bool:
        """Switch the active OCI profile for a Telegram user."""
        target = await self.get_account(telegram_user_id, account_id)
        if target is None:
            return False
        await self.conn.execute(
            "UPDATE oci_accounts SET is_active = 0 WHERE telegram_user_id = ?",
            (telegram_user_id,),
        )
        await self.conn.execute(
            "UPDATE oci_accounts SET is_active = 1 WHERE id = ? AND telegram_user_id = ?",
            (account_id, telegram_user_id),
        )
        await self.conn.commit()
        return True

    async def delete_account(self, telegram_user_id: int, account_id: str) -> bool:
        """Permanently delete an OCI profile owned by the user."""
        cursor = await self.conn.execute(
            "DELETE FROM oci_accounts WHERE id = ? AND telegram_user_id = ?",
            (account_id, telegram_user_id),
        )
        await self.conn.commit()
        return cursor.rowcount > 0


    async def add_ssh_key(self, record: SshKeyRecord) -> None:
        """Persist an SSH public key and optional AES-256-GCM encrypted private key."""
        await self.conn.execute(
            """
            INSERT INTO ssh_keys (
                id, telegram_user_id, name, key_type, public_key,
                encrypted_private_key, key_nonce, fingerprint, is_passphrase_protected, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.telegram_user_id,
                record.name,
                record.key_type,
                record.public_key,
                record.encrypted_private_key,
                record.key_nonce,
                record.fingerprint,
                int(record.is_passphrase_protected),
                record.created_at,
            ),
        )
        await self.conn.commit()

    async def list_ssh_keys(self, telegram_user_id: int) -> List[SshKeyRecord]:
        """List all stored SSH keys belonging to a Telegram user."""
        async with self.conn.execute(
            "SELECT * FROM ssh_keys WHERE telegram_user_id = ? ORDER BY created_at DESC",
            (telegram_user_id,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_ssh_key(row) for row in rows]

    async def get_ssh_key(
        self, telegram_user_id: int, key_id: str
    ) -> Optional[SshKeyRecord]:
        """Fetch a single SSH key scoped to its owning Telegram tenant."""
        async with self.conn.execute(
            "SELECT * FROM ssh_keys WHERE id = ? AND telegram_user_id = ?",
            (key_id, telegram_user_id),
        ) as cursor:
            row = await cursor.fetchone()
        return self._row_to_ssh_key(row) if row is not None else None


    async def update_ssh_key_ciphertext(
        self,
        telegram_user_id: int,
        key_id: str,
        encrypted_private_key: bytes,
        key_nonce: bytes,
        is_passphrase_protected: bool,
    ) -> None:
        """Re-encrypt an existing vault key when setting or removing a user passphrase."""
        await self.conn.execute(
            """
            UPDATE ssh_keys
            SET encrypted_private_key = ?, key_nonce = ?, is_passphrase_protected = ?
            WHERE id = ? AND telegram_user_id = ?
            """,
            (
                encrypted_private_key,
                key_nonce,
                int(is_passphrase_protected),
                key_id,
                telegram_user_id,
            ),
        )
        await self.conn.commit()

    async def delete_ssh_key(self, telegram_user_id: int, key_id: str) -> bool:
        """Delete a stored SSH key scoped to its owning Telegram tenant."""
        cursor = await self.conn.execute(
            "DELETE FROM ssh_keys WHERE id = ? AND telegram_user_id = ?",
            (key_id, telegram_user_id),
        )
        await self.conn.commit()
        return cursor.rowcount > 0

    @staticmethod
    def _row_to_ssh_key(row: aiosqlite.Row) -> SshKeyRecord:
        return SshKeyRecord(
            id=row["id"],
            telegram_user_id=row["telegram_user_id"],
            name=row["name"],
            key_type=row["key_type"],
            public_key=row["public_key"],
            encrypted_private_key=row["encrypted_private_key"],
            key_nonce=row["key_nonce"],
            fingerprint=row["fingerprint"],
            is_passphrase_protected=bool(row["is_passphrase_protected"]),
            created_at=row["created_at"],
        )

    async def create_job(self, job: HuntJob) -> None:
        """Persist a new instance sniper job."""
        await self.conn.execute(
            """
            INSERT INTO hunt_jobs (
                id, telegram_user_id, account_id, shape, ocpus, memory_gb,
                boot_volume_gb, availability_domain, image_id, subnet_id,
                ssh_public_key, display_name, status, attempts, last_error,
                instance_id, public_ip, fault_domain, advanced_options_json,
                min_retry_seconds, max_retry_seconds,
                report_interval_seconds, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job.id,
                job.telegram_user_id,
                job.account_id,
                job.shape,
                job.ocpus,
                job.memory_gb,
                job.boot_volume_gb,
                job.availability_domain,
                job.image_id,
                job.subnet_id,
                job.ssh_public_key,
                job.display_name,
                job.status.value,
                job.attempts,
                job.last_error,
                job.instance_id,
                job.public_ip,
                job.fault_domain,
                job.advanced_options_json,
                job.min_retry_seconds,
                job.max_retry_seconds,
                job.report_interval_seconds,
                job.created_at,
                job.updated_at,
            ),
        )
        await self.conn.commit()

    async def update_job(self, job: HuntJob) -> None:
        """Update job attempts, status, config overrides, and result fields."""
        job.updated_at = datetime.now(timezone.utc).isoformat()
        await self.conn.execute(
            """
            UPDATE hunt_jobs
            SET status = ?, attempts = ?, last_error = ?, instance_id = ?,
                public_ip = ?, display_name = ?, ocpus = ?, memory_gb = ?,
                availability_domain = ?, min_retry_seconds = ?, max_retry_seconds = ?,
                report_interval_seconds = ?, updated_at = ?
            WHERE id = ? AND telegram_user_id = ?
            """,
            (
                job.status.value,
                job.attempts,
                job.last_error,
                job.instance_id,
                job.public_ip,
                job.display_name,
                job.ocpus,
                job.memory_gb,
                job.availability_domain,
                job.min_retry_seconds,
                job.max_retry_seconds,
                job.report_interval_seconds,
                job.updated_at,
                job.id,
                job.telegram_user_id,
            ),
        )
        await self.conn.commit()

    async def get_job(self, telegram_user_id: int, job_id: str) -> Optional[HuntJob]:
        """Fetch a single sniper job scoped to its owning Telegram tenant."""
        async with self.conn.execute(
            "SELECT * FROM hunt_jobs WHERE id = ? AND telegram_user_id = ?",
            (job_id, telegram_user_id),
        ) as cursor:
            row = await cursor.fetchone()
        return self._row_to_job(row) if row is not None else None


    async def delete_job(self, telegram_user_id: int, job_id: str) -> bool:
        """Permanently delete a sniper job scoped to its owning Telegram tenant."""
        cursor = await self.conn.execute(
            "DELETE FROM hunt_jobs WHERE id = ? AND telegram_user_id = ?",
            (job_id, telegram_user_id),
        )
        await self.conn.commit()
        return cursor.rowcount > 0

    async def list_jobs(self, telegram_user_id: int) -> List[HuntJob]:
        """List all sniper jobs belonging to a Telegram user."""
        async with self.conn.execute(
            "SELECT * FROM hunt_jobs WHERE telegram_user_id = ? ORDER BY created_at DESC",
            (telegram_user_id,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_job(row) for row in rows]

    async def list_resumable_jobs(self) -> List[HuntJob]:
        """Load all PENDING or RUNNING jobs across tenants for startup recovery."""
        async with self.conn.execute(
            "SELECT * FROM hunt_jobs WHERE status IN (?, ?)",
            (JobStatus.PENDING.value, JobStatus.RUNNING.value),
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_job(row) for row in rows]

    async def count_active_jobs(self, telegram_user_id: int) -> int:
        """Count currently active sniper jobs for quota enforcement."""
        async with self.conn.execute(
            "SELECT COUNT(*) FROM hunt_jobs WHERE telegram_user_id = ? AND status IN (?, ?)",
            (telegram_user_id, JobStatus.PENDING.value, JobStatus.RUNNING.value),
        ) as cursor:
            row = await cursor.fetchone()
        return int(row[0]) if row is not None else 0


    async def list_all_active_accounts(self) -> List[OciAccount]:
        """Return all active OCI accounts across tenants for lifecycle event polling."""
        async with self.conn.execute("SELECT * FROM oci_accounts WHERE is_active = 1") as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_account(row) for row in rows]


    async def set_app_setting(
        self,
        key: str,
        *,
        plain_value: Optional[str] = None,
        encrypted_value: Optional[bytes] = None,
        nonce: Optional[bytes] = None,
        is_secret: bool = False,
    ) -> None:
        """Persist or override an application setting in SQLite."""
        now = datetime.now(timezone.utc).isoformat()
        await self.conn.execute(
            """
            INSERT INTO app_settings (
                key, plain_value, encrypted_value, nonce, is_secret, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                plain_value = excluded.plain_value,
                encrypted_value = excluded.encrypted_value,
                nonce = excluded.nonce,
                is_secret = excluded.is_secret,
                updated_at = excluded.updated_at
            """,
            (key, plain_value, encrypted_value, nonce, int(is_secret), now),
        )
        await self.conn.commit()

    async def delete_app_setting(self, key: str) -> None:
        """Remove a DB setting override so it falls back to environment variables."""
        await self.conn.execute("DELETE FROM app_settings WHERE key = ?", (key,))
        await self.conn.commit()

    async def list_app_settings(self) -> List[dict[str, object]]:
        """Return all stored application settings."""
        async with self.conn.execute("SELECT * FROM app_settings ORDER BY key ASC") as cursor:
            rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def add_backup_target(self, target: BackupTarget) -> None:
        """Persist a new S3/R2 backup target."""
        await self.conn.execute(
            """
            INSERT INTO backup_targets (
                id, name, endpoint_url, bucket, region, prefix, access_key_id,
                encrypted_secret_key, secret_nonce, retention_days, keep_last_n, enabled,
                last_hash, last_backup_at, last_status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target.id,
                target.name,
                target.endpoint_url,
                target.bucket,
                target.region,
                target.prefix,
                target.access_key_id,
                target.encrypted_secret_key,
                target.secret_nonce,
                target.retention_days,
                target.keep_last_n,
                int(target.enabled),
                target.last_hash,
                target.last_backup_at,
                target.last_status,
                target.created_at,
            ),
        )
        await self.conn.commit()

    async def list_backup_targets(self) -> List[BackupTarget]:
        """List all configured S3/R2 backup targets."""
        async with self.conn.execute(
            "SELECT * FROM backup_targets ORDER BY created_at ASC"
        ) as cursor:
            rows = await cursor.fetchall()
        return [self._row_to_backup_target(row) for row in rows]

    async def get_backup_target(self, target_id: str) -> Optional[BackupTarget]:
        """Fetch a single S3/R2 backup target by ID."""
        async with self.conn.execute(
            "SELECT * FROM backup_targets WHERE id = ?", (target_id,)
        ) as cursor:
            row = await cursor.fetchone()
        return self._row_to_backup_target(row) if row is not None else None

    async def update_backup_target(self, target: BackupTarget) -> None:
        """Update backup target configuration or last run status."""
        await self.conn.execute(
            """
            UPDATE backup_targets
            SET retention_days = ?, keep_last_n = ?, enabled = ?, last_hash = ?,
                last_backup_at = ?, last_status = ?
            WHERE id = ?
            """,
            (
                target.retention_days,
                target.keep_last_n,
                int(target.enabled),
                target.last_hash,
                target.last_backup_at,
                target.last_status,
                target.id,
            ),
        )
        await self.conn.commit()

    async def delete_backup_target(self, target_id: str) -> bool:
        """Delete an S3/R2 backup target."""
        cursor = await self.conn.execute("DELETE FROM backup_targets WHERE id = ?", (target_id,))
        await self.conn.commit()
        return cursor.rowcount > 0

    @staticmethod
    def _row_to_backup_target(row: aiosqlite.Row) -> BackupTarget:
        return BackupTarget(
            id=row["id"],
            name=row["name"],
            endpoint_url=row["endpoint_url"],
            bucket=row["bucket"],
            region=row["region"],
            prefix=row["prefix"],
            access_key_id=row["access_key_id"],
            encrypted_secret_key=row["encrypted_secret_key"],
            secret_nonce=row["secret_nonce"],
            retention_days=row["retention_days"],
            keep_last_n=(
                int(row["keep_last_n"])
                if "keep_last_n" in row.keys() and row["keep_last_n"] is not None
                else 0
            ),
            enabled=bool(row["enabled"]),
            last_hash=row["last_hash"],
            last_backup_at=row["last_backup_at"],
            last_status=row["last_status"],
            created_at=row["created_at"],
        )

    async def get_system_stats(self) -> dict[str, int]:
        """Return aggregate non-sensitive counts for admin monitoring."""
        stats: dict[str, int] = {}
        for key, query in (
            ("users", "SELECT COUNT(*) FROM users"),
            ("accounts", "SELECT COUNT(*) FROM oci_accounts"),
            (
                "active_jobs",
                "SELECT COUNT(*) FROM hunt_jobs WHERE status IN ('PENDING', 'RUNNING')",
            ),
            ("succeeded_jobs", "SELECT COUNT(*) FROM hunt_jobs WHERE status = 'SUCCEEDED'"),
        ):
            async with self.conn.execute(query) as cursor:
                row = await cursor.fetchone()
                stats[key] = int(row[0]) if row is not None else 0
        return stats

    @staticmethod
    def _row_to_account(row: aiosqlite.Row) -> OciAccount:
        return OciAccount(
            id=row["id"],
            telegram_user_id=row["telegram_user_id"],
            profile_name=row["profile_name"],
            tenancy_ocid=row["tenancy_ocid"],
            user_ocid=row["user_ocid"],
            fingerprint=row["fingerprint"],
            region=row["region"],
            encrypted_private_key=row["encrypted_private_key"],
            key_nonce=row["key_nonce"],
            is_active=bool(row["is_active"]),
            allow_paid=bool(row["allow_paid"]),
            auth_mode=AuthMode(row["auth_mode"]),
            compartment_ocid=row["compartment_ocid"] if "compartment_ocid" in row.keys() else None,
            created_at=row["created_at"],
        )

    @staticmethod
    def _row_to_job(row: aiosqlite.Row) -> HuntJob:
        return HuntJob(
            id=row["id"],
            telegram_user_id=row["telegram_user_id"],
            account_id=row["account_id"],
            shape=row["shape"],
            ocpus=row["ocpus"],
            memory_gb=row["memory_gb"],
            boot_volume_gb=row["boot_volume_gb"],
            availability_domain=row["availability_domain"],
            image_id=row["image_id"],
            subnet_id=row["subnet_id"],
            ssh_public_key=row["ssh_public_key"],
            display_name=row["display_name"],
            status=JobStatus(row["status"]),
            attempts=row["attempts"],
            last_error=row["last_error"],
            instance_id=row["instance_id"],
            public_ip=row["public_ip"],
            fault_domain=row["fault_domain"],
            advanced_options_json=row["advanced_options_json"],
            min_retry_seconds=row["min_retry_seconds"],
            max_retry_seconds=row["max_retry_seconds"],
            report_interval_seconds=row["report_interval_seconds"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def list_all_accounts(self) -> List[OciAccount]:
        """Return all linked OCI accounts across all tenants (for health monitoring)."""
        async with self.conn.execute(
            "SELECT * FROM oci_accounts ORDER BY created_at DESC"
        ) as cur:
            rows = await cur.fetchall()
        return [self._row_to_account(r) for r in rows]

    # ------------------------------------------------------------------
    # VM Power Schedules
    # ------------------------------------------------------------------
    async def create_vm_schedule(self, sched: VmSchedule) -> VmSchedule:
        """Persist a new daily VM power schedule."""
        await self.conn.execute(
            """
            INSERT INTO vm_schedules (
                id, telegram_user_id, account_id, instance_id, instance_name,
                action, time_hhmm, enabled, last_run_date, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sched.id,
                sched.telegram_user_id,
                sched.account_id,
                sched.instance_id,
                sched.instance_name,
                sched.action.value,
                sched.time_hhmm,
                1 if sched.enabled else 0,
                sched.last_run_date,
                sched.created_at.isoformat(),
            ),
        )
        await self.conn.commit()
        return sched

    async def list_vm_schedules(
        self, telegram_user_id: int, instance_id: Optional[str] = None
    ) -> List[VmSchedule]:
        """List VM power schedules for a user (optionally filtered by instance)."""
        if instance_id is not None:
            async with self.conn.execute(
                "SELECT * FROM vm_schedules WHERE telegram_user_id = ? AND instance_id = ? "
                "ORDER BY time_hhmm ASC",
                (telegram_user_id, instance_id),
            ) as cur:
                rows = await cur.fetchall()
        else:
            async with self.conn.execute(
                "SELECT * FROM vm_schedules WHERE telegram_user_id = ? ORDER BY time_hhmm ASC",
                (telegram_user_id,),
            ) as cur:
                rows = await cur.fetchall()
        return [self._row_to_vm_schedule(r) for r in rows]

    async def list_enabled_vm_schedules(self) -> List[VmSchedule]:
        """List all enabled VM schedules across tenants for background execution."""
        async with self.conn.execute(
            "SELECT * FROM vm_schedules WHERE enabled = 1 ORDER BY time_hhmm ASC"
        ) as cur:
            rows = await cur.fetchall()
        return [self._row_to_vm_schedule(r) for r in rows]

    async def toggle_vm_schedule(
        self, telegram_user_id: int, schedule_id: str
    ) -> Optional[VmSchedule]:
        """Toggle enabled state of a VM schedule owned by the user."""
        async with self.conn.execute(
            "SELECT * FROM vm_schedules WHERE id = ? AND telegram_user_id = ?",
            (schedule_id, telegram_user_id),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        new_enabled = 0 if row["enabled"] else 1
        await self.conn.execute(
            "UPDATE vm_schedules SET enabled = ? WHERE id = ? AND telegram_user_id = ?",
            (new_enabled, schedule_id, telegram_user_id),
        )
        await self.conn.commit()
        async with self.conn.execute(
            "SELECT * FROM vm_schedules WHERE id = ? AND telegram_user_id = ?",
            (schedule_id, telegram_user_id),
        ) as cur:
            updated = await cur.fetchone()
        return self._row_to_vm_schedule(updated) if updated else None

    async def mark_vm_schedule_ran(self, schedule_id: str, date_str: str) -> None:
        """Record the local YYYY-MM-DD date this schedule last fired."""
        await self.conn.execute(
            "UPDATE vm_schedules SET last_run_date = ? WHERE id = ?",
            (date_str, schedule_id),
        )
        await self.conn.commit()

    async def delete_vm_schedule(self, telegram_user_id: int, schedule_id: str) -> bool:
        """Delete a VM schedule owned by the user."""
        cur = await self.conn.execute(
            "DELETE FROM vm_schedules WHERE id = ? AND telegram_user_id = ?",
            (schedule_id, telegram_user_id),
        )
        await self.conn.commit()
        return cur.rowcount > 0

    @staticmethod
    def _row_to_vm_schedule(row: aiosqlite.Row) -> VmSchedule:
        return VmSchedule(
            id=row["id"],
            telegram_user_id=row["telegram_user_id"],
            account_id=row["account_id"],
            instance_id=row["instance_id"],
            instance_name=row["instance_name"],
            action=InstanceAction(row["action"]),
            time_hhmm=row["time_hhmm"],
            enabled=bool(row["enabled"]),
            last_run_date=row["last_run_date"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    # ------------------------------------------------------------------
    # Admin Audit Logs
    # ------------------------------------------------------------------
    async def add_audit_log(
        self,
        *,
        actor_user_id: int,
        actor_username: Optional[str],
        actor_role: str,
        action: str,
        target: str,
        details: str = "",
    ) -> AuditLogEntry:
        """Append an administrative action to the audit log."""
        now = datetime.now(timezone.utc)
        cur = await self.conn.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, actor_username, actor_role, action, target, details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                actor_user_id,
                actor_username,
                actor_role,
                action,
                target,
                details,
                now.isoformat(),
            ),
        )
        await self.conn.commit()
        return AuditLogEntry(
            id=int(cur.lastrowid or 0),
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            target=target,
            details=details,
            created_at=now,
        )

    async def list_audit_logs(self, limit: int = 200) -> List[AuditLogEntry]:
        """Return recent audit log entries ordered newest first."""
        async with self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ) as cur:
            rows = await cur.fetchall()
        return [
            AuditLogEntry(
                id=int(r["id"]),
                actor_user_id=int(r["actor_user_id"]),
                actor_username=r["actor_username"],
                actor_role=str(r["actor_role"]),
                action=str(r["action"]),
                target=str(r["target"]),
                details=str(r["details"] or ""),
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]

    async def clear_audit_logs(self) -> int:
        """Delete all audit log entries (SuperAdmin only). Returns deleted row count."""
        cur = await self.conn.execute("DELETE FROM audit_logs")
        await self.conn.commit()
        return cur.rowcount

    async def update_account_compartment(
        self, telegram_user_id: int, account_id: str, compartment_ocid: Optional[str]
    ) -> None:
        """Set or clear the active compartment OCID for an OCI account."""
        await self.conn.execute(
            "UPDATE oci_accounts SET compartment_ocid = ? WHERE id = ? AND telegram_user_id = ?",
            (compartment_ocid, account_id, telegram_user_id),
        )
        await self.conn.commit()

    async def list_all_jobs(self, limit: int = 2000) -> List[HuntJob]:
        """Return hunt jobs across all users for analytics."""
        async with self.conn.execute(
            "SELECT * FROM hunt_jobs ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ) as cur:
            rows = await cur.fetchall()
        return [self._row_to_job(r) for r in rows]

    # ------------------------------------------------------------------
    # Hunt Templates
    # ------------------------------------------------------------------
    async def create_hunt_template(self, tpl: HuntTemplate) -> HuntTemplate:
        """Persist a reusable hunt job template."""
        await self.conn.execute(
            """
            INSERT INTO hunt_templates (
                id, telegram_user_id, name, account_id, shape, ocpus, memory_gb,
                boot_volume_gb, availability_domain, image_id, subnet_id,
                display_name_prefix, cloud_init_script, ssh_public_key, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tpl.id,
                tpl.telegram_user_id,
                tpl.name,
                tpl.account_id,
                tpl.shape,
                tpl.ocpus,
                tpl.memory_gb,
                tpl.boot_volume_gb,
                tpl.availability_domain,
                tpl.image_id,
                tpl.subnet_id,
                tpl.display_name_prefix,
                tpl.cloud_init_script,
                tpl.ssh_public_key,
                tpl.created_at.isoformat(),
            ),
        )
        await self.conn.commit()
        return tpl

    async def list_hunt_templates(self, telegram_user_id: int) -> List[HuntTemplate]:
        """List saved hunt templates for a user."""
        async with self.conn.execute(
            "SELECT * FROM hunt_templates WHERE telegram_user_id = ? ORDER BY created_at DESC",
            (telegram_user_id,),
        ) as cur:
            rows = await cur.fetchall()
        return [self._row_to_hunt_template(r) for r in rows]

    async def get_hunt_template(
        self, telegram_user_id: int, template_id: str
    ) -> Optional[HuntTemplate]:
        """Fetch a single hunt template owned by the user."""
        async with self.conn.execute(
            "SELECT * FROM hunt_templates WHERE id = ? AND telegram_user_id = ?",
            (template_id, telegram_user_id),
        ) as cur:
            row = await cur.fetchone()
        return self._row_to_hunt_template(row) if row else None

    async def delete_hunt_template(self, telegram_user_id: int, template_id: str) -> bool:
        """Delete a hunt template owned by the user."""
        cur = await self.conn.execute(
            "DELETE FROM hunt_templates WHERE id = ? AND telegram_user_id = ?",
            (template_id, telegram_user_id),
        )
        await self.conn.commit()
        return cur.rowcount > 0

    @staticmethod
    def _row_to_hunt_template(row: aiosqlite.Row) -> HuntTemplate:
        return HuntTemplate(
            id=row["id"],
            telegram_user_id=row["telegram_user_id"],
            name=row["name"],
            account_id=row["account_id"],
            shape=row["shape"],
            ocpus=row["ocpus"],
            memory_gb=row["memory_gb"],
            boot_volume_gb=row["boot_volume_gb"],
            availability_domain=row["availability_domain"],
            image_id=row["image_id"],
            subnet_id=row["subnet_id"],
            display_name_prefix=row["display_name_prefix"],
            cloud_init_script=row["cloud_init_script"],
            ssh_public_key=row["ssh_public_key"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    async def get_panel_message(self, chat_id: int, user_id: int, panel_key: str) -> Optional[int]:
        """Return the last active panel message_id for (chat_id, user_id, panel_key)."""
        async with self.conn.execute(
            "SELECT message_id FROM panel_messages "
            "WHERE chat_id = ? AND user_id = ? AND panel_key = ?",
            (chat_id, user_id, panel_key),
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["message_id"]) if row is not None else None

    async def set_panel_message(
        self, chat_id: int, user_id: int, panel_key: str, message_id: int
    ) -> None:
        """Persist the latest active panel message_id for (chat_id, user_id, panel_key)."""
        await self.conn.execute(
            """
            INSERT INTO panel_messages (chat_id, user_id, panel_key, message_id)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(chat_id, user_id, panel_key) DO UPDATE SET
                message_id = excluded.message_id
            """,
            (chat_id, user_id, panel_key, message_id),
        )
        await self.conn.commit()


    @property
    def write_lock(self) -> asyncio.Lock:
        """Async lock serializing multi-step write transactions."""
        return self._write_lock

    async def get_fsm_record(
        self, bot_id: int, chat_id: int, user_id: int, destiny: str
    ) -> tuple[Optional[str], Dict[str, Any]]:
        """Retrieve persisted FSM state string and JSON data dictionary."""
        async with self.conn.execute(
            """
            SELECT state, data_json FROM fsm_states
            WHERE bot_id = ? AND chat_id = ? AND user_id = ? AND destiny = ?
            """,
            (bot_id, chat_id, user_id, destiny),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None, {}
        try:
            data = json.loads(row["data_json"] or "{}")
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        return row["state"], data

    async def set_fsm_state(
        self, bot_id: int, chat_id: int, user_id: int, destiny: str, state: Optional[str]
    ) -> None:
        """Persist or clear FSM state while preserving stored data."""
        now = datetime.now(timezone.utc).isoformat()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO fsm_states (
                    bot_id, chat_id, user_id, destiny, state, data_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, '{}', ?)
                ON CONFLICT(bot_id, chat_id, user_id, destiny) DO UPDATE SET
                    state = excluded.state,
                    updated_at = excluded.updated_at
                """,
                (bot_id, chat_id, user_id, destiny, state, now),
            )
            await self.conn.commit()

    async def set_fsm_data(
        self, bot_id: int, chat_id: int, user_id: int, destiny: str, data: Dict[str, Any]
    ) -> None:
        """Persist FSM data dictionary while preserving current state."""
        now = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(data, ensure_ascii=False, default=str)
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO fsm_states (
                    bot_id, chat_id, user_id, destiny, state, data_json, updated_at
                )
                VALUES (?, ?, ?, ?, NULL, ?, ?)
                ON CONFLICT(bot_id, chat_id, user_id, destiny) DO UPDATE SET
                    data_json = excluded.data_json,
                    updated_at = excluded.updated_at
                """,
                (bot_id, chat_id, user_id, destiny, payload, now),
            )
            await self.conn.commit()

    async def get_ssh_known_host(self, host: str, port: int) -> Optional[str]:
        """Return stored SSH host key fingerprint for (host, port) if known."""
        async with self.conn.execute(
            "SELECT fingerprint FROM ssh_known_hosts WHERE host = ? AND port = ?",
            (host, port),
        ) as cursor:
            row = await cursor.fetchone()
        return str(row["fingerprint"]) if row is not None else None

    async def upsert_ssh_known_host(self, host: str, port: int, fingerprint: str) -> None:
        """Record or update a trusted SSH host key fingerprint."""
        now = datetime.now(timezone.utc).isoformat()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO ssh_known_hosts (host, port, fingerprint, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(host, port) DO UPDATE SET
                    fingerprint = excluded.fingerprint,
                    last_seen_at = excluded.last_seen_at
                """,
                (host, port, fingerprint, now, now),
            )
            await self.conn.commit()

    async def delete_ssh_known_host(self, host: str, port: int) -> bool:
        """Remove a stored SSH host key fingerprint (e.g., after VM rebuild)."""
        async with self._write_lock:
            cursor = await self.conn.execute(
                "DELETE FROM ssh_known_hosts WHERE host = ? AND port = ?",
                (host, port),
            )
            await self.conn.commit()
            return cursor.rowcount > 0
