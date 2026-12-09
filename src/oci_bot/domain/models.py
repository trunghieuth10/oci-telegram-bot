"""Pure domain models, enums, and Always Free business rules."""

from __future__ import annotations

import html
import ipaddress
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from urllib.parse import urlparse


class DomainError(Exception):
    """Base exception for domain rule violations."""


class AlwaysFreeViolationError(DomainError):
    """Raised when a requested compute shape exceeds Always Free limits."""


class QuotaExceededError(DomainError):
    """Raised when a Telegram user exceeds their account or job quota."""


class AccountNotFoundError(DomainError):
    """Raised when a requested OCI account does not exist for the tenant."""


class JobNotFoundError(DomainError):
    """Raised when a requested sniper job does not exist for the tenant."""


class UserRole(str, Enum):
    """Staff & user access roles."""

    USER = "USER"
    MODERATOR = "MODERATOR"
    ADMIN = "ADMIN"


class UserTier(str, Enum):
    """Subscription tiers governing feature access and resource quotas."""

    FREE = "FREE"
    PRO = "PRO"
    VIP = "VIP"


@dataclass(frozen=True, slots=True)
class PlanConfig:
    """Configurable subscription plan definition persisted in SQLite."""

    name: str
    display_name: str
    max_accounts: int
    max_concurrent_jobs: int
    allow_ssh_terminal: bool
    allow_key_vault: bool
    min_hunt_interval_seconds: int = 0
    description: str = ""
    is_system: bool = False


@dataclass(frozen=True, slots=True)
class TierEntitlements:
    """Computed feature flags and quotas for a user tier."""

    tier: UserTier
    max_accounts: int
    max_concurrent_jobs: int
    allow_ssh_terminal: bool
    allow_key_vault: bool
    plan_name: str = ""
    min_hunt_interval_seconds: int = 0


class TierPolicy:
    """Centralized RBAC & tier entitlement matrix with dynamic DB overrides."""

    _MATRIX = {
        UserTier.FREE: TierEntitlements(
            tier=UserTier.FREE,
            max_accounts=1,
            max_concurrent_jobs=1,
            allow_ssh_terminal=False,
            allow_key_vault=False,
            plan_name="FREE",
            min_hunt_interval_seconds=300,
        ),
        UserTier.PRO: TierEntitlements(
            tier=UserTier.PRO,
            max_accounts=5,
            max_concurrent_jobs=3,
            allow_ssh_terminal=True,
            allow_key_vault=True,
            plan_name="PRO",
        ),
        UserTier.VIP: TierEntitlements(
            tier=UserTier.VIP,
            max_accounts=15,
            max_concurrent_jobs=5,
            allow_ssh_terminal=True,
            allow_key_vault=True,
            plan_name="VIP",
        ),
    }
    _DYNAMIC_PLANS: Dict[str, PlanConfig] = {}

    @classmethod
    def set_dynamic_plans(cls, plans: Dict[str, PlanConfig]) -> None:
        """Hot-reload dynamic plan quotas from SQLite."""
        cls._DYNAMIC_PLANS = {k.upper(): v for k, v in plans.items()}

    @classmethod
    def for_plan_name(cls, plan_name: str) -> TierEntitlements:
        """Resolve entitlements for any built-in or custom plan name."""
        key = plan_name.strip().upper() or "FREE"
        dyn = cls._DYNAMIC_PLANS.get(key)
        if dyn is not None:
            mapped_tier = UserTier(key) if key in ("FREE", "PRO", "VIP") else UserTier.VIP
            return TierEntitlements(
                tier=mapped_tier,
                max_accounts=dyn.max_accounts,
                max_concurrent_jobs=dyn.max_concurrent_jobs,
                allow_ssh_terminal=dyn.allow_ssh_terminal,
                allow_key_vault=dyn.allow_key_vault,
                plan_name=dyn.name,
                min_hunt_interval_seconds=dyn.min_hunt_interval_seconds,
            )
        mapped_tier = UserTier(key) if key in ("FREE", "PRO", "VIP") else UserTier.FREE
        return cls._MATRIX.get(mapped_tier, cls._MATRIX[UserTier.FREE])

    @classmethod
    def for_user(cls, user: "User", *, is_superadmin: bool = False) -> TierEntitlements:
        """Resolve entitlements; SuperAdmin has unlimited, staff receive at least VIP."""
        if is_superadmin:
            return TierEntitlements(
                tier=UserTier.VIP,
                max_accounts=999999,
                max_concurrent_jobs=999999,
                allow_ssh_terminal=True,
                allow_key_vault=True,
                min_hunt_interval_seconds=0,
                plan_name="SUPERADMIN (UNLIMITED)",
            )
        effective_name = (user.plan_name or user.tier.value).upper()
        if effective_name != "FREE" and user.tier_expires_at:
            try:
                exp = datetime.fromisoformat(user.tier_expires_at)
                if exp < datetime.now(timezone.utc):
                    effective_name = "FREE"
            except ValueError:
                pass
        assigned = cls.for_plan_name(effective_name)
        if user.is_admin or user.role in (UserRole.ADMIN, UserRole.MODERATOR):
            if effective_name == "FREE":
                return cls.for_plan_name("VIP")
            return assigned
        return assigned


class FeatureLockedError(DomainError):
    """Raised when a FREE-tier user accesses a PRO/VIP feature."""


class JobStatus(str, Enum):
    """Lifecycle states for an asynchronous OCI instance hunt job."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    SUCCEEDED = "SUCCEEDED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


class InstanceAction(str, Enum):
    """Supported OCI compute instance power/lifecycle actions."""

    START = "START"
    STOP = "STOP"
    SOFTSTOP = "SOFTSTOP"
    RESET = "RESET"
    TERMINATE = "TERMINATE"


class AuthMode(str, Enum):
    """OCI request signing authentication modes."""

    API_KEY = "api_key"
    INSTANCE_PRINCIPAL = "instance_principal"


class BurstableBaseline(str, Enum):
    """OCI burstable VM baseline OCPU utilization tiers."""

    BASELINE_1_8 = "BASELINE_1_8"
    BASELINE_1_2 = "BASELINE_1_2"
    BASELINE_1_1 = "BASELINE_1_1"


@dataclass(frozen=True, slots=True)
class User:
    """Represents a Telegram user tenant with per-user quotas."""

    telegram_user_id: int
    username: Optional[str]
    is_admin: bool = False
    role: UserRole = UserRole.USER
    max_accounts: int = 1
    max_concurrent_jobs: int = 1
    tier: UserTier = UserTier.FREE
    plan_name: str = ""
    tier_expires_at: Optional[str] = None
    is_banned: bool = False
    vault_salt: Optional[bytes] = None
    vault_verifier: Optional[bytes] = None
    vault_verifier_nonce: Optional[bytes] = None
    timezone_name: str = "Asia/Ho_Chi_Minh"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass(frozen=True, slots=True)
class OciAccount:
    """Stored OCI profile metadata with encrypted private key material."""

    id: str
    telegram_user_id: int
    profile_name: str
    tenancy_ocid: str
    user_ocid: str
    fingerprint: str
    region: str
    encrypted_private_key: bytes
    key_nonce: bytes
    is_active: bool = False
    allow_paid: bool = False
    auth_mode: AuthMode = AuthMode.API_KEY
    compartment_ocid: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass(frozen=True, slots=True)
class DecryptedOciCredentials:
    """In-memory decrypted OCI credentials; never persisted to disk or logs."""

    account_id: str
    telegram_user_id: int
    profile_name: str
    tenancy_ocid: str
    user_ocid: str
    fingerprint: str
    region: str
    private_key_pem: str
    allow_paid: bool = False
    auth_mode: AuthMode = AuthMode.API_KEY
    compartment_ocid: Optional[str] = None

    @property
    def effective_compartment_id(self) -> str:
        return self.compartment_ocid or self.tenancy_ocid


@dataclass(frozen=True, slots=True)
class ShapeConfig:
    """Compute shape specification for OCI instance provisioning."""

    shape: str
    ocpus: float
    memory_gb: float
    boot_volume_gb: int = 50


@dataclass(frozen=True, slots=True)
class AdvancedLaunchOptions:
    """Optional advanced OCI launch parameters (burstable, shielded, reservations, metadata)."""

    fault_domain: Optional[str] = None
    ipxe_script: Optional[str] = None
    custom_metadata: Dict[str, str] = field(default_factory=dict)
    baseline_ocpu_utilization: Optional[BurstableBaseline] = None
    is_shielded: bool = False
    is_confidential: bool = False
    capacity_reservation_id: Optional[str] = None
    disable_legacy_imds: bool = True


@dataclass(frozen=True, slots=True)
class VnicInfo:
    """Virtual Network Interface Card (VNIC) attachment details."""

    vnic_id: str
    attachment_id: str
    display_name: str
    private_ip: Optional[str]
    public_ip: Optional[str]
    is_primary: bool


@dataclass(frozen=True, slots=True)
class InstanceSummary:
    """Read-only summary view of an OCI compute instance."""

    instance_id: str
    display_name: str
    lifecycle_state: str
    shape: str
    availability_domain: str
    region: str
    public_ip: Optional[str] = None
    private_ip: Optional[str] = None
    time_created: str = ""


@dataclass(frozen=True, slots=True)
class InstancePerformanceMetrics:
    """Aggregated OCI Monitoring performance snapshot for a compute instance."""

    instance_id: str
    window_label: str
    cpu_current: Optional[float] = None
    cpu_avg: Optional[float] = None
    cpu_max: Optional[float] = None
    memory_current: Optional[float] = None
    memory_avg: Optional[float] = None
    memory_max: Optional[float] = None
    load_avg: Optional[float] = None
    net_in_kbps: Optional[float] = None
    net_out_kbps: Optional[float] = None
    disk_read_kbps: Optional[float] = None
    disk_write_kbps: Optional[float] = None
    sample_count: int = 0
    note: Optional[str] = None


@dataclass(frozen=True, slots=True)
class InstanceDetails:
    """Full detailed inspection view from OCI GetInstance."""

    instance_id: str
    display_name: str
    compartment_id: str
    lifecycle_state: str
    shape: str
    ocpus: Optional[float]
    memory_gb: Optional[float]
    availability_domain: str
    fault_domain: Optional[str]
    region: str
    time_created: str
    freeform_tags: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, str] = field(default_factory=dict)
    vnics: List[VnicInfo] = field(default_factory=list)
    os_name: Optional[str] = None
    default_ssh_user: str = "opc"
    last_started_at: Optional[str] = None
    uptime_source: str = "created"


@dataclass(frozen=True, slots=True)
class WorkRequestStatus:
    """Status summary for an asynchronous OCI Work Request."""

    work_request_id: str
    operation_type: str
    status: str
    percent_complete: float


@dataclass(frozen=True, slots=True)
class ConsoleConnectionInfo:
    """Serial console connection details for troubleshooting an instance."""

    connection_id: str
    connection_string: str
    fingerprint: str


@dataclass(slots=True)
class HuntJob:
    """Persistent state for a concurrent OCI instance sniper job."""

    id: str
    telegram_user_id: int
    account_id: str
    shape: str
    ocpus: float
    memory_gb: float
    boot_volume_gb: int
    availability_domain: str
    image_id: str
    subnet_id: str
    ssh_public_key: str
    display_name: str
    status: JobStatus = JobStatus.PENDING
    attempts: int = 0
    last_error: Optional[str] = None
    instance_id: Optional[str] = None
    public_ip: Optional[str] = None
    fault_domain: Optional[str] = None
    advanced_options_json: Optional[str] = None
    min_retry_seconds: Optional[float] = None
    max_retry_seconds: Optional[float] = None
    report_interval_seconds: Optional[float] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass(frozen=True, slots=True)
class ShapeOption:
    """Available OCI compute shape discovered from the tenancy."""

    shape: str
    is_flexible: bool
    min_ocpus: float = 1.0
    max_ocpus: float = 2.0
    min_memory_gb: float = 1.0
    max_memory_gb: float = 12.0
    processor_description: str = ""


@dataclass(frozen=True, slots=True)
class ImageOption:
    """Compatible OS image discovered for a specific OCI shape."""

    image_id: str
    display_name: str
    operating_system: str
    operating_system_version: str


@dataclass(frozen=True, slots=True)
class SubnetOption:
    """Virtual network subnet discovered in the tenancy."""

    subnet_id: str
    display_name: str
    cidr_block: str
    is_public: bool


@dataclass(frozen=True, slots=True)
class SshKeyRecord:
    """Stored SSH keypair or public key scoped to a Telegram tenant."""

    id: str
    telegram_user_id: int
    name: str
    key_type: str
    public_key: str
    encrypted_private_key: Optional[bytes]
    key_nonce: Optional[bytes]
    fingerprint: str
    is_passphrase_protected: bool = False
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def has_private_key(self) -> bool:
        """Return True if an encrypted private key is stored alongside the public key."""
        return self.encrypted_private_key is not None and self.key_nonce is not None


@dataclass(slots=True)
class BackupTarget:
    """Configuration and runtime state for a single S3 or Cloudflare R2 backup stream."""

    id: str
    name: str
    endpoint_url: str
    bucket: str
    region: str
    prefix: str
    access_key_id: str
    encrypted_secret_key: bytes
    secret_nonce: bytes
    retention_days: int = 30
    keep_last_n: int = 0
    enabled: bool = True
    last_hash: Optional[str] = None
    last_backup_at: Optional[str] = None
    last_status: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AlwaysFreePolicy:
    """Enforces Oracle Cloud Always Free compute & storage guardrails (2026 limits)."""

    FREE_ARM_SHAPE = "VM.Standard.A1.Flex"
    FREE_MICRO_SHAPE = "VM.Standard.E2.1.Micro"
    MAX_FREE_A1_OCPUS = 2.0
    MAX_FREE_A1_MEMORY_GB = 12.0
    MAX_FREE_BOOT_VOLUME_GB = 200
    MIN_BOOT_VOLUME_GB = 47

    @classmethod
    def set_limits(
        cls,
        *,
        max_a1_ocpus: float = 2.0,
        max_a1_memory_gb: float = 12.0,
        max_boot_volume_gb: int = 200,
    ) -> None:
        """Update Always Free guardrail thresholds dynamically from config."""
        cls.MAX_FREE_A1_OCPUS = max(1.0, float(max_a1_ocpus))
        cls.MAX_FREE_A1_MEMORY_GB = max(1.0, float(max_a1_memory_gb))
        cls.MAX_FREE_BOOT_VOLUME_GB = max(cls.MIN_BOOT_VOLUME_GB, int(max_boot_volume_gb))

    @classmethod
    def validate(cls, config: ShapeConfig, allow_paid: bool = False) -> None:
        """Validate that the requested shape stays within Always Free boundaries."""
        if allow_paid:
            if config.boot_volume_gb < cls.MIN_BOOT_VOLUME_GB:
                raise AlwaysFreeViolationError(
                    f"Boot volume must be at least {cls.MIN_BOOT_VOLUME_GB} GB."
                )
            return

        if config.shape not in (cls.FREE_ARM_SHAPE, cls.FREE_MICRO_SHAPE):
            raise AlwaysFreeViolationError(
                f"Shape '{config.shape}' is not eligible for Always Free. "
                "Enable paid shapes on this profile to use it."
            )

        if config.shape == cls.FREE_ARM_SHAPE:
            if config.ocpus <= 0 or config.ocpus > cls.MAX_FREE_A1_OCPUS:
                raise AlwaysFreeViolationError(
                    f"Always Free {cls.FREE_ARM_SHAPE} allows at most "
                    f"{cls.MAX_FREE_A1_OCPUS} OCPUs."
                )
            if config.memory_gb <= 0 or config.memory_gb > cls.MAX_FREE_A1_MEMORY_GB:
                raise AlwaysFreeViolationError(
                    f"Always Free {cls.FREE_ARM_SHAPE} allows at most "
                    f"{cls.MAX_FREE_A1_MEMORY_GB} GB RAM."
                )

        if config.boot_volume_gb < cls.MIN_BOOT_VOLUME_GB:
            raise AlwaysFreeViolationError(
                f"Boot volume must be at least {cls.MIN_BOOT_VOLUME_GB} GB."
            )
        if config.boot_volume_gb > cls.MAX_FREE_BOOT_VOLUME_GB:
            raise AlwaysFreeViolationError(
                f"Boot volume cannot exceed {cls.MAX_FREE_BOOT_VOLUME_GB} GB on Always Free."
            )


def parse_oci_config_block(raw_text: str) -> Optional[Dict[str, str]]:
    """Parse an OCI Console Configuration File Preview block into required fields."""
    parsed: Dict[str, str] = {}
    section_name: Optional[str] = None
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            candidate = line[1:-1].strip()
            if candidate and candidate.upper() != "DEFAULT":
                section_name = candidate
            continue
        if "=" in line:
            key, value = line.split("=", maxsplit=1)
            parsed[key.strip().lower()] = value.strip()

    required = ("user", "fingerprint", "tenancy", "region")
    if all(parsed.get(k) for k in required):
        result: Dict[str, str] = {
            "user_ocid": parsed["user"],
            "fingerprint": parsed["fingerprint"],
            "tenancy_ocid": parsed["tenancy"],
            "region": parsed["region"],
        }
        if section_name:
            result["profile_name"] = section_name[:32]
        return result
    return None


def resolve_default_ssh_user(
    operating_system: Optional[str] = None,
    image_display_name: Optional[str] = None,
    metadata: Optional[Dict[str, str]] = None,
) -> str:
    """Determine the default SSH username for an OCI instance from OS/image/metadata."""
    if metadata:
        for key in ("ssh_user", "default_ssh_user", "default_user"):
            explicit = str(metadata.get(key) or "").strip()
            if explicit and len(explicit) <= 32 and " " not in explicit:
                return explicit

    combined = f"{operating_system or ''} {image_display_name or ''}".lower()
    if "ubuntu" in combined:
        return "ubuntu"
    if "rocky" in combined:
        return "rocky"
    if "almalinux" in combined or "alma" in combined:
        return "almalinux"
    if "debian" in combined:
        return "debian"
    if "alpine" in combined:
        return "alpine"
    if any(k in combined for k in ("oracle", "centos", "red hat", "rhel", "fedora")):
        return "opc"
    return "opc"


def _format_duration_compact(elapsed: int) -> str:
    days, rem = divmod(max(0, elapsed), 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m {secs}s"
    return f"{minutes}m {secs}s"


def format_instance_uptime(
    time_created: str,
    lifecycle_state: str,
    *,
    last_started_at: Optional[str] = None,
    uptime_source: str = "created",
) -> str:
    """Compute human-readable uptime from last_started_at or time_created when RUNNING."""
    if lifecycle_state != "RUNNING":
        return f"N/A ({lifecycle_state})"
    raw = (last_started_at or time_created or "").strip()
    if not raw:
        return "Unknown"
    try:
        normalized = raw.replace("Z", "+00:00")
        ref_dt = datetime.fromisoformat(normalized)
        if ref_dt.tzinfo is None:
            ref_dt = ref_dt.replace(tzinfo=timezone.utc)
        elapsed = max(0, int((datetime.now(timezone.utc) - ref_dt).total_seconds()))
    except ValueError:
        return "Unknown"
    dur = _format_duration_compact(elapsed)
    if uptime_source == "monitoring_90d_plus":
        return f"≥ {dur} (90d+ continuous)"
    if uptime_source == "monitoring":
        return dur
    return f"{dur} (from created)"


@dataclass(frozen=True, slots=True)
class SecurityRuleInfo:
    """Single ingress or egress rule inside an OCI Security List."""

    direction: str
    protocol: str
    cidr: str
    port_min: Optional[int] = None
    port_max: Optional[int] = None
    description: str = ""
    index: int = 0


@dataclass(frozen=True, slots=True)
class SecurityListSummary:
    """Security list metadata and ingress/egress rules for a subnet."""

    security_list_id: str
    display_name: str
    subnet_id: str
    ingress_rules: List[SecurityRuleInfo] = field(default_factory=list)
    egress_rules: List[SecurityRuleInfo] = field(default_factory=list)


CLOUD_INIT_PRESETS: Dict[str, tuple[str, str]] = {
    "docker": (
        "🐳 Docker + Compose",
        "#!/bin/bash\nset -e\ncurl -fsSL https://get.docker.com | sh\n"
        "systemctl enable --now docker\nusermod -aG docker ubuntu || true\n",
    ),
    "bbr_swap": (
        "⚡ TCP BBR + 2GB Swap",
        "#!/bin/bash\nset -e\n"
        "echo 'tcp_bbr' > /etc/modules-load.d/bbr.conf\n"
        "sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr\n"
        "if [ ! -f /swapfile ]; then fallocate -l 2G /swapfile && chmod 600 /swapfile && "
        "mkswap /swapfile && swapon /swapfile && "
        "echo '/swapfile none swap sw 0 0' >> /etc/fstab; fi\n",
    ),
    "hardening": (
        "🛡️ Fail2ban + UFW SSH",
        "#!/bin/bash\nset -e\napt-get update -y && apt-get install -y fail2ban ufw\n"
        "ufw allow 22/tcp && ufw --force enable\nsystemctl enable --now fail2ban\n",
    ),
}


@dataclass(frozen=True, slots=True)
class VolumeInfo:
    """Boot or Block Volume attached to an OCI instance or compartment."""

    volume_id: str
    display_name: str
    size_gb: int
    lifecycle_state: str
    is_boot: bool
    attachment_id: Optional[str] = None


@dataclass(frozen=True, slots=True)
class VolumeBackupInfo:
    """Boot or Block Volume backup record."""

    backup_id: str
    volume_id: str
    display_name: str
    size_gb: int
    lifecycle_state: str
    is_boot: bool
    created_at: datetime


@dataclass(frozen=True, slots=True)
class AccountHealthResult:
    """Result of an OCI account API connectivity/auth health check."""

    account_id: str
    profile_name: str
    telegram_user_id: int
    region: str
    healthy: bool
    status_message: str
    checked_at: datetime


@dataclass(slots=True)
class VmSchedule:
    """Recurring daily power schedule for an OCI compute instance."""

    id: str
    telegram_user_id: int
    account_id: str
    instance_id: str
    instance_name: str
    action: InstanceAction
    time_hhmm: str
    enabled: bool
    created_at: datetime
    last_run_date: Optional[str] = None


@dataclass(frozen=True, slots=True)
class AuditLogEntry:
    """Immutable administrative audit trail record."""

    id: int
    actor_user_id: int
    actor_username: Optional[str]
    actor_role: str
    action: str
    target: str
    details: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class CompartmentInfo:
    """OCI Compartment metadata."""

    compartment_id: str
    name: str
    description: str = ""
    lifecycle_state: str = "ACTIVE"


@dataclass(frozen=True, slots=True)
class VcnInfo:
    """OCI Virtual Cloud Network metadata."""

    vcn_id: str
    display_name: str
    cidr_block: str
    lifecycle_state: str = "AVAILABLE"


@dataclass(frozen=True, slots=True)
class HuntTemplate:
    """Saved 1-tap reusable hunt job configuration template."""

    id: str
    telegram_user_id: int
    name: str
    account_id: str
    shape: str
    ocpus: float
    memory_gb: float
    boot_volume_gb: int
    availability_domain: str
    image_id: str
    subnet_id: str
    display_name_prefix: str
    cloud_init_script: Optional[str]
    ssh_public_key: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class SniperAnalytics:
    """Aggregated sniper performance analytics across jobs."""

    total_jobs: int
    succeeded_jobs: int
    running_jobs: int
    failed_or_cancelled: int
    success_rate_pct: float
    by_shape: Dict[str, tuple[int, int]]
    by_ad: Dict[str, tuple[int, int]]
    best_hours: List[tuple[int, int]]


def chunk_log_lines(
    title: str,
    lines: List[str],
    *,
    max_chars: int = 3800,
    max_chunks: int = 4,
) -> List[str]:
    """Split formatted log lines into Telegram-safe HTML <pre> chunks (newest preserved)."""
    if not lines:
        return []
    chunks: List[str] = []
    current_lines: List[str] = []
    current_len = 0

    for raw in lines:
        esc = html.escape(raw)
        if len(esc) > max_chars - 120:
            esc = esc[: max_chars - 123] + "..."
        added = len(esc) + (1 if current_lines else 0)
        if current_lines and current_len + added > max_chars - 120:
            chunks.append("\n".join(current_lines))
            current_lines = [esc]
            current_len = len(esc)
        else:
            current_lines.append(esc)
            current_len += added
    if current_lines:
        chunks.append("\n".join(current_lines))

    if len(chunks) > max_chunks:
        chunks = chunks[-max_chunks:]

    total = len(chunks)
    out: List[str] = []
    for idx, body in enumerate(chunks, 1):
        part_tag = f" [Part {idx}/{total}]" if total > 1 else ""
        out.append(
            f"<b>{html.escape(title)} ({len(lines)} lines){part_tag}:</b>\n<pre>{body}</pre>"
        )
    return out


def validate_public_http_url(raw_url: str) -> str:
    """Validate an HTTP(S) URL and block loopback/private/link-local SSRF targets."""
    val = (raw_url or "").strip()
    if not val:
        return ""
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a valid hostname.")
    host = parsed.hostname.strip().lower()
    if host in ("localhost", "ip6-localhost"):
        raise ValueError("Localhost URLs are not allowed for security reasons.")
    ip_candidates: List[str] = []
    try:
        ipaddress.ip_address(host.strip("[]"))
        ip_candidates = [host.strip("[]")]
    except ValueError:
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            infos = socket.getaddrinfo(host, port)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
        ip_candidates = [info[4][0] for info in infos if info and info[4]]
        if not ip_candidates:
            raise ValueError(f"Hostname '{host}' resolved to no IP addresses.") from None
    for ip_str in ip_candidates:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            raise ValueError(f"Blocked private or internal IP target ({addr}).")
    return val


async def async_validate_public_http_url(raw_url: str) -> str:
    """Non-blocking async wrapper for validate_public_http_url."""
    import asyncio
    return await asyncio.to_thread(validate_public_http_url, raw_url)
