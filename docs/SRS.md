# Software Requirements Specification (SRS)
## Multi-Tenant Oracle Cloud Infrastructure (OCI) Telegram Bot

### 1. Purpose & Scope
This system provides a multi-tenant Telegram bot that enables any Telegram user to securely onboard and manage multiple Oracle Cloud Infrastructure (OCI) accounts, perform interactive compute/network operations, and run concurrent Always Free instance-hunting ("sniper") jobs.

#### 1.1 Important Compliance & Account Signup Boundary
Oracle Cloud Infrastructure account registration requires human identity verification (credit/debit card validation, SMS verification, and CAPTCHA challenges) and has no public signup API. Therefore:
- The bot **does not** attempt automated CAPTCHA bypass or fraudulent account creation.
- Instead, `/register` and `/connect` provide an interactive **Guided Onboarding & API Key Linking Wizard** that walks users through creating an OCI Free Tier account on `cloud.oracle.com`, generating an API signing key pair, and securely linking their OCI credentials into their private encrypted vault.

---

### 2. User Roles & Multi-Tenancy
- **Standard Telegram User (`telegram_user_id`)**:
  - Strictly isolated to their own encrypted OCI profiles, compute operations, and sniper jobs.
  - Can register multiple OCI account profiles (e.g., `sg-free-1`, `tokyo-payg`).
  - Subject to configurable per-user quotas (e.g., max OCI profiles, max concurrent sniper jobs) and command rate limits.
- **Bot Administrator (`ADMIN_USER_IDS`)**:
  - Can inspect aggregate system health (`/admin_stats`) without ever viewing or decrypting any user's OCI private keys.

---

### 3. Functional Requirements

| ID | Feature | Description | Priority |
| :--- | :--- | :--- | :--- |
| FR-01 | Guided Onboarding (`/start`, `/register`) | Step-by-step instructions to sign up on Oracle Cloud and generate an OCI API key pair. | High |
| FR-02 | Multi-Account Vault (`/connect`, `/accounts`) | Interactive FSM wizard to input `tenancy_ocid`, `user_ocid`, `fingerprint`, `region`, and `.pem` private key. Validates credentials live via `IdentityClient.get_user()`. Immediately deletes the Telegram message containing the `.pem` key. | High |
| FR-03 | Account Switching & Removal (`/use`, `/disconnect`) | Switch active OCI profile per user or permanently purge an account and its encrypted key. | High |
| FR-04 | Compute Management (`/instances`) | List instances across compartments, view public/private IPs and lifecycle state, and execute `START`, `STOP`, `SOFTSTOP`, `RESET`, `TERMINATE` actions via inline keyboards. | High |
| FR-05 | Auto-VCN & Subnet Discovery | Automatically locate an existing public subnet or provision a Free Tier VCN, Internet Gateway, Route Table, and Public Subnet if none exists. | Medium |
| FR-06 | Concurrent Instance Sniper (`/hunt`, `/tasks`) | Launch multiple instance-creation jobs concurrently (e.g., `VM.Standard.A1.Flex` or `VM.Standard.E2.1.Micro`) across selected Availability Domains with jittered backoff on `500 Out of host capacity` and `429 TooManyRequests`. | High |
| FR-07 | Always Free Guardrails | Enforce Free Tier limits by default (2 OCPU / 12 GB RAM for `VM.Standard.A1.Flex` per June 2026 Oracle policy, max 2 `VM.Standard.E2.1.Micro`, max 200 GB total boot volume) unless the user explicitly enables `allow_paid`. | High |
| FR-08 | Real-Time Notifications & Persistence | Notify the user immediately on Telegram when an instance is provisioned (including Public IP) and resume active sniper jobs automatically after bot restart. | High |

---

### 4. Non-Functional Requirements
- **Language**: 100% of source code, identifiers, docstrings, comments, tests, and docs must be in English.
- **Security**: AES-256-GCM encryption at rest; zero plaintext secrets in logs; strict `telegram_user_id` tenant isolation; non-root container execution.
- **Performance**: Non-blocking async architecture (`aiogram` 3.x + `asyncio.to_thread` for synchronous OCI SDK calls) with `asyncio.Semaphore` concurrency control.
- **Maintainability**: Clean Architecture, Python 3.11+ type annotations, automated tests with `pytest` (>= 85% coverage).

---

### 6. Extended Infrastructure, Automation & Governance (v1.0.0)
- **Firewall & Network**: Inspect subnet Security List Ingress & Egress rules, add `TCP`/`UDP`/`ICMP`/`ALL` rules, remove rules with confirmation, and rotate Ephemeral Public IPs on VNICs.
- **Storage & Quota**: View attached Boot and Block Volumes, track total compartment storage against the 200 GB Always Free limit, and create/delete incremental volume backups.
- **Scheduled VM Power**: Configure daily `START` / `SOFTSTOP` schedules per instance in the configured system timezone.
- **Periodic Account Health Monitoring**: Automated 6-hour OCI API/auth checks alerting account owners and admins on authentication or suspension errors, plus on-demand checks in `/accounts`, **VM Overload Monitor** (CPU/RAM >= 75% alerts for PRO+ users), **Host Server Startup/Reboot** alerts to SuperAdmins, and 75% default host CPU/RAM/Disk thresholds, **Cloud-Init** bootstrap scripts, **Multi-AD Round-Robin** hunting, **Multi-Compartment & VCN Management**, **Saved Hunt Templates**, **`/analytics`** sniper statistics, `/exit` & `/empty` input helpers, and automatic stray message & paired close cleanup.
- **Dynamic Plans, RBAC & Audit Logs**: SQLite-backed subscription plans (`FREE` 300s min hunt interval, `PRO`, `VIP`, SuperAdmin-only `UNLIMITED`), `USER`/`MODERATOR`/`ADMIN` roles, and an immutable Admin Audit Log (clearable only by `.env` SuperAdmins).
- **Backup & Restore**: Automated S3/Cloudflare R2 and Telegram Admin `.tar.gz` backups with multi-delete and integrity-checked restore.
