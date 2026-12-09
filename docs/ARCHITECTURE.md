# System Architecture
## TeleOCI Bot — Multi-Tenant OCI Telegram Manager (v1.0.0)

### 1. Architectural Pattern: Clean Architecture
The codebase is organized under `src/oci_bot/` into four decoupled layers with inward-pointing dependencies:

1. **Domain Layer (`domain/`)**:
   - Pure Python dataclasses and enums (`User`, `UserRole`, `SubscriptionTier`, `PlanConfig`, `OciAccount`, `HuntJob`, `InstanceSummary`, `InstancePerformance`, `SshKeyRecord`, `BackupTarget`, `ShapeConfig`, `JobStatus`).
   - Business rules such as `AlwaysFreePolicy` validation (enforcing 2026 Free Tier boundaries: up to 2 OCPUs / 12 GB RAM for `VM.Standard.A1.Flex` and 200 GB boot volume caps).
   - Zero dependencies on Telegram, SQLite, or the OCI SDK.

2. **Application Layer (`application/`)**:
   - `AccountService`, `ComputeService`, `SniperEngine`, `SshKeyVaultService` in `services.py`.
   - `BackupService` in `backup_service.py` handling encrypted `app_settings`, scheduled S3/R2 and Telegram Admin snapshots, and integrity-checked SQLite restores.
   - `AccountHealthMonitor` (6-hour OCI API/auth health checks), `VmOverloadMonitor` (15-min VM CPU/RAM >= 75% overload alerts for PRO+ users), and `VmScheduleService` (daily `HH:MM` VM power scheduler).
   - Orchestrates concurrent `asyncio.Task` sniper workers, enforces per-plan quotas and minimum hunt intervals (`300s` on `FREE`), and recovers active jobs on startup.

3. **Infrastructure Layer (`infrastructure/`)**:
   - `crypto/vault.py`: AES-256-GCM tenant-bound encryption and PBKDF2-HMAC-SHA256 passphrase wrapping.
   - `db/repository.py`: Async SQLite (`aiosqlite`) persistence for `users`, `plans`, `oci_accounts`, `hunt_jobs`, `ssh_keys`, `backup_targets`, and encrypted `app_settings`.
   - `oci/client.py` & `oci/console_runner.py`: OCI SDK wrapper (Compute, VirtualNetwork, Monitoring) and temporary-config OCI CLI runner.
   - `ssh/session_manager.py`: In-memory `asyncssh` session manager with idle expiration and automatic secret wiping.
   - `backup/s3_client.py`: Zero-dependency SigV4 S3 and Cloudflare R2 Bearer API client with paginated object listing.
   - `monitoring/log_buffer.py` & `monitoring/system_monitor.py`: Timezone-aware in-memory ring buffer with secret redaction and host CPU/RAM/Disk alerting.

4. **Presentation Layer (`presentation/`)**:
   - `aiogram` 3.x routers (`onboarding.py`, `accounts.py`, `instances.py`, `sniper.py`, `keys.py`, `admin.py`), role-based `menu.py`, paginated `keyboards/inline.py`, and `middlewares/rate_limit.py` (throttling, ban enforcement, and maintenance mode).

### 2. Core Database Tables
- `users`: `telegram_user_id` (PK), `username`, `role` (`USER`/`MODERATOR`/`ADMIN`), `tier`, `plan_name`, `tier_expires_at`, `is_banned`, `ban_reason`.
- `plans`: `name` (PK), `display_name`, `max_accounts`, `max_concurrent_jobs`, `allow_ssh_terminal`, `allow_key_vault`, `min_hunt_interval_seconds`.
- `oci_accounts`: Encrypted PEM (`encrypted_private_key`), `nonce`, `fingerprint`, `tenancy_ocid`, `user_ocid`, `region`, `is_active`.
- `hunt_jobs`: Shape, OCPU/RAM/Boot specs, AD, subnet, image, `min_interval_seconds`, `max_interval_seconds`, `report_interval_seconds`, `status`, `attempts`.
- `ssh_keys`: Encrypted private/public SSH keys with optional user passphrase protection.
- `backup_targets` & `app_settings`: Encrypted S3/R2 target credentials and runtime software settings.
- `vm_schedules`: Daily recurring `START`/`SOFTSTOP` schedules per instance.
- `audit_logs`: Immutable administrative audit trail (SuperAdmin-only clear).
- `hunt_templates`: Saved 1-tap reusable sniper templates.
