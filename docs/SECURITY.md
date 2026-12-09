# Security Architecture & Threat Model
## Multi-Tenant OCI Telegram Bot

### 1. Core Security Controls

1. **Authenticated Encryption at Rest (AES-256-GCM)**:
   - Every OCI RSA private key (`.pem`) is encrypted using `cryptography.hazmat.primitives.ciphers.aead.AESGCM` with a 256-bit master key (`VAULT_MASTER_KEY`).
   - Each encryption operation generates a fresh 12-byte CSPRNG nonce (`os.urandom(12)`).
   - **Cross-Tenant Binding (AAD)**: The `telegram_user_id` is passed as Associated Authenticated Data (`f"tenant:{telegram_user_id}".encode("utf-8")`) during both encryption and decryption. Even if an attacker alters a row's owner ID in the database, decryption will fail with `InvalidTag`.

2. **Zero-Disk-Key & Zero-Chat-Secret Policy**:
   - Uploaded `.pem` keys and pasted PEM blocks are deleted from Telegram chat history immediately using `bot.delete_message()` before processing.
   - OCI SDK clients are constructed in memory (`oci.config.validate_config`) using `key_content` rather than writing temporary `.pem` files to `/tmp` or disk.

3. **Strict Tenant Isolation**:
   - Every repository method (`get_account`, `list_accounts`, `delete_account`, `get_job`, `cancel_job`) requires `telegram_user_id` in the SQL `WHERE` clause.

4. **Sensitive Data Redaction in Logs**:
   - A custom logging filter redacts PEM headers, `ocid1.*` identifiers (masking middle segments), and bot tokens so secrets never leak to stdout or log aggregators.

5. **Abuse & Rate-Limit Protection**:
   - `RateLimitMiddleware` throttles excessive Telegram commands per user.
   - Per-user quotas limit maximum linked OCI accounts and concurrent sniper jobs.

6. **Container Hardening**:
   - Production `Dockerfile` uses a multi-stage build, `python:3.11-slim`, and executes under a dedicated unprivileged `appuser` (`UID 10001`).

---

### 2. Threat Matrix

| Threat | Mitigation |
| :--- | :--- |
| Database leak exposes OCI private keys | Keys are encrypted with AES-256-GCM; master key lives only in environment/secret manager. |
| IDOR: User A accesses User B's OCI profile | All queries filter by `telegram_user_id` AND AES-GCM AAD binds ciphertext to `telegram_user_id`. |
| Private key remains visible in Telegram chat | Bot calls `delete_message` immediately upon receiving key material and warns user if permissions prevent deletion. |
| Unbounded sniper loops cause OCI account ban | Bounded semaphore, randomized jitter (45–90s), and exponential backoff on HTTP 429. |
| Accidental paid-tier billing | `AlwaysFreePolicy` rejects shapes/sizes exceeding Free Tier limits unless `allow_paid` is explicitly enabled. |

5. **User Vault Passphrase Wrapping (PBKDF2-HMAC-SHA256)**:
   - Users can optionally lock their SSH Key Vault with a personal passphrase; keys are re-encrypted with PBKDF2-HMAC-SHA256 derived keys + AES-256-GCM, and the passphrase is never persisted in plaintext.

6. **SuperAdmin Isolation & Admin Audit Trail**:
   - Root `.env` `ADMIN_USER_IDS` are synced on startup as `ADMIN` and hidden from other Admins, Moderators, and Users; they cannot be banned, demoted, or deleted.
   - Sensitive administrative actions (`BAN`, `UNBAN`, `DELETE_USER`, `SET_ROLE`, `DELETE_PLAN`, `RESTORE_BACKUP`) are recorded in `audit_logs`; only `.env` SuperAdmins can clear audit logs.

7. **Destructive Action Confirmation Guardrails**:
   - Destructive compute, firewall, storage, backup, and user-management operations (`STOP`, `TERMINATE`, `Rotate Public IP`, Security List rule deletion, Volume Backup deletion, DB restore, User deletion) require explicit inline confirmation before execution.

8. **SSH Trust-On-First-Use (TOFU) & SSRF Protection**:
   - SSH sessions record and verify each host's SHA-256 public key fingerprint in `ssh_known_hosts` on first connection and abort on unexpected host-key changes.
   - Outbound webhook URLs are validated with `validate_public_http_url()` to block loopback, private, and link-local metadata IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`).

9. **Encrypted Backup Bundles & Anti-Escalation Upgrade Controls**:
   - Snapshot bundles are optionally encrypted with `VAULT_MASTER_KEY` (`TELEOCI_ENC_V1`) while remaining backward-compatible with legacy `.tar.gz` archives.
   - `/upgrade` requests enforce a strict whitelist of requestable plans (blocking `FREE`/`UNLIMITED`/staff roles), bounded durations (`1–3650` days), per-user cooldowns, and staff hierarchy checks on approval.

- **OCI Console & Container Isolation**: OCI Console is restricted to SuperAdmins only, runs with an allowlisted environment (no `BOT_TOKEN` or `VAULT_MASTER_KEY`), and the Docker image runs as non-root `USER appuser` (`10001:10001`).
