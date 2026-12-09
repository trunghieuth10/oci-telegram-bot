# TeleOCI Bot — Multi-Tenant OCI Telegram Manager

A production-ready, asynchronous Telegram bot (**v1.0.0**) built with **Python 3.11+**, **aiogram 3.x**, **asyncssh**, and the **Oracle Cloud Infrastructure (OCI) Python SDK**. It enables multi-tenant OCI account management, compute monitoring, firewall/storage/IP operations, interactive SSH access, concurrent Always Free instance hunting, scheduled VM power, dynamic subscription plans, role-based administration with audit logging, and encrypted multi-target backups.

## Key Features

- **Multi-Tenant Encrypted Account Vault (`/connect`, `/accounts`)**:
  - Each Telegram user (`telegram_user_id`) manages isolated OCI profiles with **AES-256-GCM** encryption and tenant-bound Associated Authenticated Data (AAD).
  - Secret messages (`.pem` files, keys, passphrases) are deleted from chat immediately after ingestion.
  - Paginated profile switching, confirmation-gated disconnection, manual **`🩺 Check Health`**, and **Multi-Compartment & VCN Management**.
- **Guided OCI Onboarding (`/register`)**:
  - Step-by-step instructions for [Oracle Cloud Free Tier](https://www.oracle.com/cloud/free/) signup (human CAPTCHA, phone, and card verification) and API key configuration.
- **Compute Operations, Performance, Firewall, Storage & SSH (`/instances`)**:
  - Paginated instance list with local-timezone creation timestamps and live uptime calculation.
  - Instance control panel (`START`, `STOP`, `SOFTSTOP`, `RESET`, `TERMINATE`) with confirmation prompts on destructive actions.
  - **Performance Metrics**: CPU, Memory, Load Average, Network In/Out, and Disk Read/Write across `1h`, `6h`, `24h`, and `7d` windows via OCI Monitoring.
  - **VNIC & Public IP Rotation**: Inspect, attach, or detach VNICs, and rotate Ephemeral Public IPs (`🔄 Rotate Public IP`) with confirmation.
  - **Security List Management**: View subnet Ingress & Egress rules, add `TCP`/`UDP`/`ICMP`/`ALL` rules, and delete rules with confirmation.
  - **Boot/Block Volumes & 200 GB Quota**: View attached volumes, monitor Always Free 200 GB compartment storage usage, and create/delete incremental volume backups.
  - **Scheduled VM Power (`⏰ Schedules`)**: Configure daily recurring `START` / `SOFTSTOP` schedules per instance in the configured timezone.
  - **Interactive SSH Terminal**: Run shell commands directly from Telegram using Vault keys or passwords, with idle auto-wipe and chunked multi-message output for long results.
- **Encrypted SSH Key Vault (`/vault`)**:
  - Generate **Ed25519** or **RSA-4096** keypairs or upload existing keys, with optional **PBKDF2-HMAC-SHA256 + AES-256-GCM** user passphrase locking and paginated key browsing.
- **Concurrent Instance Sniper (`/hunt`, `/tasks`)**:
  - Interactive wizard with paginated Shape, OS Image, Subnet, and Vault SSH key selection, quick `1` / `2` instance buttons, **Cloud-Init** auto-bootstrap presets (`Docker`, `TCP BBR + Swap`, `Fail2ban + UFW`, or custom script), and **Multi-AD Round-Robin** hunting across all Availability Domains.
  - Concurrent worker engine (1–5 instances per batch) with automatic VCN/public subnet provisioning, configurable Always Free guardrails (default `VM.Standard.A1.Flex` up to 2 OCPUs / 12 GB RAM, `VM.Standard.E2.1.Micro`, 200 GB boot volume; adjustable via `always_free_max_*` in Admin Config), direct job restart without cancelling, jittered retry presets (`30-60s`, `60-95s`, `95-120s`, `110-125s`, default **`110-125s`**), HTTP `429` exponential backoff, and automatic recovery on restart.
  - Default report frequency of **180 minutes**, live log expansion (`+15 Lines` up to `100`), **Saved Hunt Templates** (1-tap re-launch), and **`/analytics`** sniper success rate statistics.
- **Dynamic Plans, Quotas, RBAC & Audit Logs (`/upgrade`, `/admin`)**:
  - SQLite-backed dynamic plans (`FREE` with 300s minimum hunt interval, `PRO`, `VIP`, and SuperAdmin-only `♾️ UNLIMITED`). User `/upgrade` requests are strictly validated against requestable plans (`1–3650` days, anti-spam cooldown, no privilege escalation) with instant Admin approve/reject callbacks.
  - Role-based access control (`USER`, `MODERATOR`, `ADMIN`, plus `.env` SuperAdmins protected from modification or visibility by other staff).
  - User search (single or multiple `@username`/ID queries with pagination), batch/single Ban & Unban, `/unban_request` workflow, and full user deletion.
  - **Admin Audit Log (`📋 Audit Logs`)**: Paginated audit trail of administrative actions; only `.env` SuperAdmins can clear logs.
  - Persistent role-aware Quick Menu (Reply Keyboard) with Admin button toggles, single-panel auto-delete (SQLite-backed across restarts), unified Bot Name/Description from Admin Config, optional auto-delete of user messages, `/cancel` / `/exit` / `/empty` input helpers, and paired command cleanup when tapping `✖️ Close`.
- **Backups, Restore & Host/Account Monitoring (`/admin`, `/status`, `/log`)**:
  - Periodic background OCI account health monitor (every 6 hours) and **VM Overload Monitor** alerting **PRO+ users** when their running instance CPU or RAM exceeds thresholds (default **75%**).
  - Automated AES-256-GCM encrypted SQLite snapshots (`1h` on change / `24h` unchanged, 30-day retention, configurable `keep_last_n` pruning, and one-tap delete-all) over async `httpx` to **S3 / Cloudflare R2** (SigV4 or R2 API Bearer Token) and **Telegram Admin** recipients.
  - Paginated S3/R2 object browser with single download, delete, multi-delete, and one-tap restore.
  - Restore from uploaded Telegram `.tar.gz` bundles (auto-deletes uploaded message on success) with `.pre_restore.bak` safety backup and `PRAGMA integrity_check`.
  - SQLite WAL mode with `busy_timeout`, persistent SQLite-backed FSM storage (`SqliteFsmStorage`), configurable OCI SDK threadpool (`oci_threadpool_workers`), SSRF-protected webhooks, built-in OCI CLI Console runner, host CPU/RAM/Disk alerting, and **Host Server Startup/Reboot** notifications to SuperAdmins.
  - Unified timezone formatting across logs, status panels, instances, audit logs, and backup timestamps.

## Quick Start

### 1. Generate a 256-bit Master Key
```bash
python3 -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

### 2. Configure Environment
```bash
cp .env.example .env
# Set BOT_TOKEN, VAULT_MASTER_KEY, ADMIN_USER_IDS, and LOG_TIMEZONE in .env
```

### 3. Run with Docker Compose (Non-Root, Host Network Build & Runtime)
```bash
docker compose up -d --build --force-recreate
```

### 4. Local Development & Static Checks
```bash
pip install -e ".[dev]"
ruff check src
bandit -r src
```

## Documentation
- [Software Requirements Specification](docs/SRS.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)
