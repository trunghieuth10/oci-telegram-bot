"""Inline keyboard builders with visual status icons for Telegram bot interactions."""

from __future__ import annotations

from typing import Dict, List

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from oci_bot.domain.models import (
    HuntJob,
    InstanceAction,
    InstanceSummary,
    JobStatus,
    OciAccount,
    VnicInfo,
)

_STATUS_ICONS: Dict[JobStatus, str] = {
    JobStatus.RUNNING: "🟢",
    JobStatus.PAUSED: "⏸️",
    JobStatus.PENDING: "🟡",
    JobStatus.SUCCEEDED: "✅",
    JobStatus.CANCELLED: "⚪",
    JobStatus.FAILED: "🔴",
}

_INSTANCE_STATE_ICONS: Dict[str, str] = {
    "RUNNING": "🟢",
    "STOPPED": "🔴",
    "STOPPING": "🟡",
    "STARTING": "🟡",
    "PROVISIONING": "🟡",
    "TERMINATING": "🟠",
}


def build_accounts_keyboard(
    accounts: List[OciAccount], page: int = 0, page_size: int = 8
) -> InlineKeyboardMarkup:
    """Build paginated inline buttons to switch or disconnect OCI profiles."""
    total_pages = max(1, (len(accounts) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    chunk = accounts[page * page_size : (page + 1) * page_size]
    rows: List[List[InlineKeyboardButton]] = []
    for acc in chunk:
        marker = "✅ " if acc.is_active else "☁️ "
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{marker}{acc.profile_name} ({acc.region})",
                    callback_data=f"acc:use:{acc.id}",
                ),
                InlineKeyboardButton(
                    text="🗑️ Disconnect",
                    callback_data=f"acc:del:{acc.id}",
                ),
            ]
        )
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"acc:page:{page - 1}"))
    if page + 1 < total_pages:
        nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"acc:page:{page + 1}"))
    if nav:
        rows.append(nav)
    active_acc = next((a for a in accounts if a.is_active), accounts[0] if accounts else None)
    comp_cb = f"acc:comp:{active_acc.id}" if active_acc is not None else "acc:list:0"
    rows.append(
        [
            InlineKeyboardButton(text="🩺 Check Health", callback_data="acc:health:0"),
            InlineKeyboardButton(text="📁 Compartments & VCNs", callback_data=comp_cb),
        ]
    )
    rows.append([InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_instances_keyboard(
    instances: List[InstanceSummary], page: int = 0, page_size: int = 10
) -> InlineKeyboardMarkup:
    """Build paginated clickable instance selector list."""
    total_pages = max(1, (len(instances) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    chunk = instances[page * page_size : (page + 1) * page_size]
    rows: List[List[InlineKeyboardButton]] = []
    for inst in chunk:
        short_id = inst.instance_id[-12:]
        icon = _INSTANCE_STATE_ICONS.get(inst.lifecycle_state, "⚪")
        ip_label = f" · {inst.public_ip}" if inst.public_ip else ""
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{icon} {inst.display_name} [{inst.lifecycle_state}]{ip_label}",
                    callback_data=f"inst:VIEW:{short_id}",
                )
            ]
        )
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"inst:PAGE:{page - 1}"))
    if page + 1 < total_pages:
        nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"inst:PAGE:{page + 1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_instance_control_keyboard(short_id: str) -> InlineKeyboardMarkup:
    """Build full action panel for a single selected OCI compute instance."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"inst:VIEW:{short_id}"),
                InlineKeyboardButton(text="📊 Performance", callback_data=f"inst:PERF:{short_id}"),
                InlineKeyboardButton(text="🌐 VNICs", callback_data=f"inst:VNICS:{short_id}"),
            ],
            [
                InlineKeyboardButton(
                    text="▶️ Start", callback_data=f"inst:{InstanceAction.START.value}:{short_id}"
                ),
                InlineKeyboardButton(
                    text="⏸️ SoftStop",
                    callback_data=f"inst:{InstanceAction.SOFTSTOP.value}:{short_id}",
                ),
                InlineKeyboardButton(
                    text="⏹️ Stop", callback_data=f"inst:{InstanceAction.STOP.value}:{short_id}"
                ),
                InlineKeyboardButton(
                    text="🔄 Reboot", callback_data=f"inst:{InstanceAction.RESET.value}:{short_id}"
                ),
            ],
            [
                InlineKeyboardButton(
                    text="🛡️ Security List", callback_data=f"inst:SECLIST:{short_id}"
                ),
                InlineKeyboardButton(text="💾 Volumes", callback_data=f"inst:VOLS:{short_id}"),
                InlineKeyboardButton(text="⏰ Schedules", callback_data=f"inst:SCHED:{short_id}"),
            ],
            [
                InlineKeyboardButton(text="✏️ Rename", callback_data=f"inst:RENAME:{short_id}"),
                InlineKeyboardButton(
                    text="🖥️ Console SSH", callback_data=f"inst:CONSOLE:{short_id}"
                ),
                InlineKeyboardButton(
                    text="🔐 SSH Terminal", callback_data=f"inst:SSH:{short_id}"
                ),
            ],
            [
                InlineKeyboardButton(text="🗑️ Terminate", callback_data=f"inst:TERM_ASK:{short_id}")
            ],
            [InlineKeyboardButton(text="⬅️ Back to Instance List", callback_data="inst:LIST:0")],
        ]
    )


def build_instance_performance_keyboard(
    short_id: str, current_window: str = "1h"
) -> InlineKeyboardMarkup:
    """Time-window selector and navigation for an instance's OCI performance metrics."""
    windows = ["1h", "6h", "24h", "7d"]
    win_buttons = [
        InlineKeyboardButton(
            text=f"{'✓ ' if w == current_window else ''}{w}",
            callback_data=f"instperf:{w}:{short_id}",
        )
        for w in windows
    ]
    return InlineKeyboardMarkup(
        inline_keyboard=[
            win_buttons,
            [
                InlineKeyboardButton(
                    text="🔄 Refresh", callback_data=f"instperf:{current_window}:{short_id}"
                ),
                InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VIEW:{short_id}"),
            ],
        ]
    )


def build_terminate_confirm_keyboard(short_id: str) -> InlineKeyboardMarkup:
    """Confirm instance termination with choice to delete or preserve the boot volume."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="💥 Terminate & Delete Boot Volume",
                    callback_data=f"inst:TERM_DEL:{short_id}",
                )
            ],
            [
                InlineKeyboardButton(
                    text="💾 Terminate & Keep Boot Volume",
                    callback_data=f"inst:TERM_KEEP:{short_id}",
                )
            ],
            [InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VIEW:{short_id}")],
        ]
    )


def build_vnics_keyboard(short_id: str, vnics: List[VnicInfo]) -> InlineKeyboardMarkup:
    """Build inline buttons to attach a secondary VNIC or detach non-primary VNICs."""
    rows: List[List[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text="➕ Attach Secondary VNIC (Public IP)",
                callback_data=f"vnic:attach:{short_id}",
            )
        ]
    ]
    for vnic in vnics:
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🔄 Rotate Public IP ({vnic.display_name})",
                    callback_data=f"vnic:rotip:{vnic.vnic_id[-24:]}",
                )
            ]
        )
        if not vnic.is_primary:
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"🔌 Detach {vnic.display_name} ({vnic.private_ip or 'N/A'})",
                        callback_data=f"vnic:detach:{vnic.attachment_id[-24:]}",
                    )
                ]
            )
    rows.append([InlineKeyboardButton(text="⬅️ Back", callback_data=f"inst:VIEW:{short_id}")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_jobs_keyboard(
    jobs: List[HuntJob], page: int = 0, page_size: int = 8
) -> InlineKeyboardMarkup:
    """Build paginated clickable job selector list; tapping any job opens its control panel."""
    total_pages = max(1, (len(jobs) + page_size - 1) // page_size)
    page = max(0, min(page, total_pages - 1))
    chunk = jobs[page * page_size : (page + 1) * page_size]
    rows: List[List[InlineKeyboardButton]] = []
    for job in chunk:
        icon = _STATUS_ICONS.get(job.status, "⚪")
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{icon} {job.display_name} · {job.status.value} ({job.attempts})",
                    callback_data=f"job:view:{job.id}",
                )
            ]
        )
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️ Prev", callback_data=f"job:page:{page - 1}"))
    if page + 1 < total_pages:
        nav.append(InlineKeyboardButton(text="Next ▶️", callback_data=f"job:page:{page + 1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_job_control_keyboard(job: HuntJob) -> InlineKeyboardMarkup:
    """Build full button control panel for a single selected sniper job."""
    rows: List[List[InlineKeyboardButton]] = []
    if job.status == JobStatus.RUNNING:
        rows.append(
            [
                InlineKeyboardButton(text="⏸️ Pause", callback_data=f"job:pause:{job.id}"),
                InlineKeyboardButton(text="🔁 Restart", callback_data=f"job:restart:{job.id}"),
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"job:view:{job.id}"),
                InlineKeyboardButton(text="📜 Logs (15)", callback_data=f"job:log:{job.id}"),
            ]
        )
    elif job.status == JobStatus.PAUSED:
        rows.append(
            [
                InlineKeyboardButton(text="▶️ Resume", callback_data=f"job:resume:{job.id}"),
                InlineKeyboardButton(text="🔁 Restart", callback_data=f"job:restart:{job.id}"),
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"job:view:{job.id}"),
                InlineKeyboardButton(text="📜 Logs (15)", callback_data=f"job:log:{job.id}"),
            ]
        )
    elif job.status in (JobStatus.CANCELLED, JobStatus.FAILED):
        rows.append(
            [
                InlineKeyboardButton(text="🔁 Restart Job", callback_data=f"job:restart:{job.id}"),
                InlineKeyboardButton(text="🗑️ Delete Job", callback_data=f"job:delete:{job.id}"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"job:view:{job.id}"),
                InlineKeyboardButton(text="📜 Logs (15)", callback_data=f"job:log:{job.id}"),
            ]
        )
    else:
        rows.append(
            [
                InlineKeyboardButton(text="🔄 Refresh", callback_data=f"job:view:{job.id}"),
                InlineKeyboardButton(text="📜 Logs (15)", callback_data=f"job:log:{job.id}"),
                InlineKeyboardButton(text="🗑️ Delete Job", callback_data=f"job:delete:{job.id}"),
            ]
        )

    if job.status in (JobStatus.RUNNING, JobStatus.PAUSED, JobStatus.PENDING):
        rows.append(
            [
                InlineKeyboardButton(text="✏️ Edit Name", callback_data=f"job:name:{job.id}"),
                InlineKeyboardButton(text="⚙️ OCPU/RAM", callback_data=f"job:shape:{job.id}"),
                InlineKeyboardButton(text="🌐 Switch AD", callback_data=f"job:ad:{job.id}"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(
                    text="⏱️ Retry Interval", callback_data=f"job:intmenu:{job.id}"
                ),
                InlineKeyboardButton(text="📊 Report Freq", callback_data=f"job:repmenu:{job.id}"),
            ]
        )
        rows.append(
            [
                InlineKeyboardButton(text="🛑 Cancel Job", callback_data=f"job:cancel:{job.id}"),
            ]
        )

    rows.append(
        [InlineKeyboardButton(text="💾 Save as Template", callback_data=f"job:tpl_save:{job.id}")]
    )
    rows.append([InlineKeyboardButton(text="⬅️ Back to Job List", callback_data="job:list:0")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_interval_presets_keyboard(job_id: str) -> InlineKeyboardMarkup:
    """Quick preset buttons plus custom input option for per-job retry interval."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="⚡ 30–60s", callback_data=f"job:intset:{job_id}:30:60"),
                InlineKeyboardButton(text="🛡️ 60–95s", callback_data=f"job:intset:{job_id}:60:95"),
            ],
            [
                InlineKeyboardButton(
                    text="🐢 95–120s", callback_data=f"job:intset:{job_id}:95:120"
                ),
                InlineKeyboardButton(
                    text="🦥 110–125s", callback_data=f"job:intset:{job_id}:110:125"
                ),
            ],
            [
                InlineKeyboardButton(
                    text="⌨️ Custom Interval", callback_data=f"job:intcustom:{job_id}"
                )
            ],
            [InlineKeyboardButton(text="⬅️ Back", callback_data=f"job:view:{job_id}")],
        ]
    )


def build_report_presets_keyboard(job_id: str) -> InlineKeyboardMarkup:
    """Quick preset buttons plus custom input option for periodic report frequency."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="📊 Every 30m", callback_data=f"job:repset:{job_id}:1800"
                ),
                InlineKeyboardButton(
                    text="📊 Every 3h (180m)", callback_data=f"job:repset:{job_id}:10800"
                ),
            ],
            [
                InlineKeyboardButton(
                    text="📊 Every 3h", callback_data=f"job:repset:{job_id}:10800"
                ),
                InlineKeyboardButton(text="🔕 Off", callback_data=f"job:repset:{job_id}:0"),
            ],
            [
                InlineKeyboardButton(
                    text="⌨️ Custom Report Freq", callback_data=f"job:repcustom:{job_id}"
                )
            ],
            [InlineKeyboardButton(text="⬅️ Back", callback_data=f"job:view:{job_id}")],
        ]
    )


def build_ssh_session_keyboard() -> InlineKeyboardMarkup:
    """Button to immediately close the active SSH session and wipe keys from RAM."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🛑 Close & Wipe SSH Key", callback_data="ssh:close")]
        ]
    )


def build_log_keyboard(
    job_id: str = "", limit: int = 15, is_system: bool = False
) -> InlineKeyboardMarkup:
    """Buttons to refresh logs, show +15 more lines, enter custom count, or close."""
    max_limit = 500
    next_limit = min(max_limit, limit + 15)
    prefix = "syslog" if is_system else "log"
    suffix = "" if is_system or not job_id else f":{job_id}"

    row1 = [
        InlineKeyboardButton(
            text="🔄 Refresh", callback_data=f"{prefix}:refresh:{limit}{suffix}"
        ),
    ]
    if limit < max_limit:
        row1.append(
            InlineKeyboardButton(
                text=f"📄 +{next_limit - limit} Lines",
                callback_data=f"{prefix}:more:{next_limit}{suffix}",
            )
        )
    row1.append(
        InlineKeyboardButton(
            text="🔢 Custom Lines",
            callback_data=f"{prefix}:custom:{limit}{suffix}",
        )
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            row1,
            [InlineKeyboardButton(text="✖️ Close", callback_data="msg:close")],
        ]
    )


def build_timezone_keyboard() -> InlineKeyboardMarkup:
    """Preset IANA timezones plus custom input option."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🇻🇳 Asia/Ho_Chi_Minh (+07)", callback_data="tz:set:Asia/Ho_Chi_Minh"
                ),
                InlineKeyboardButton(
                    text="🇸🇬 Asia/Singapore (+08)", callback_data="tz:set:Asia/Singapore"
                ),
            ],
            [
                InlineKeyboardButton(text="🇯🇵 Asia/Tokyo (+09)", callback_data="tz:set:Asia/Tokyo"),
                InlineKeyboardButton(text="🌍 UTC (+00)", callback_data="tz:set:UTC"),
            ],
            [
                InlineKeyboardButton(
                    text="🇺🇸 America/New_York", callback_data="tz:set:America/New_York"
                ),
                InlineKeyboardButton(text="⌨️ Custom Timezone", callback_data="tz:custom"),
            ],
        ]
    )
