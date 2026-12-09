"""Asynchronous wrapper around the official Oracle Cloud Infrastructure (OCI) SDK."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from oci_bot.domain.models import (
    AdvancedLaunchOptions,
    AuthMode,
    CompartmentInfo,
    ConsoleConnectionInfo,
    DecryptedOciCredentials,
    ImageOption,
    InstanceAction,
    InstanceDetails,
    InstancePerformanceMetrics,
    InstanceSummary,
    SecurityListSummary,
    SecurityRuleInfo,
    ShapeOption,
    SubnetOption,
    VcnInfo,
    VnicInfo,
    VolumeBackupInfo,
    VolumeInfo,
    WorkRequestStatus,
    resolve_default_ssh_user,
)

logger = logging.getLogger(__name__)


class OciError(Exception):
    """Base error for OCI API operations."""


class OciCapacityError(OciError):
    """Raised when OCI reports Out of host capacity (HTTP 500)."""


class OciRateLimitError(OciError):
    """Raised when OCI throttles requests (HTTP 429)."""


class OciAuthError(OciError):
    """Raised when OCI credentials are invalid or unauthorized (HTTP 401/404)."""


class OciClientAdapter:
    """Thread-safe async adapter executing synchronous OCI SDK calls in a worker pool."""

    def __init__(self, max_concurrent_calls: int = 10) -> None:
        self._semaphore = asyncio.Semaphore(max_concurrent_calls)

    @staticmethod
    def _build_client_kwargs(
        creds: DecryptedOciCredentials,
    ) -> Tuple[dict[str, Any], dict[str, Any]]:
        """Build OCI SDK config & optional Instance Principal signer in memory."""
        import oci

        if creds.auth_mode == AuthMode.INSTANCE_PRINCIPAL:
            signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
            return {"region": creds.region}, {"signer": signer}

        config = {
            "user": creds.user_ocid,
            "key_content": creds.private_key_pem,
            "fingerprint": creds.fingerprint,
            "tenancy": creds.tenancy_ocid,
            "region": creds.region,
        }
        oci.config.validate_config(config)
        return config, {}

    @staticmethod
    def _translate_service_error(exc: Exception) -> OciError:
        """Map OCI ServiceError status/messages to typed domain-friendly exceptions."""
        status = getattr(exc, "status", None)
        code = str(getattr(exc, "code", ""))
        message = str(getattr(exc, "message", exc))
        lowered = message.lower()

        if status == 429 or "toomanyrequests" in code.lower():
            return OciRateLimitError(f"OCI rate limit exceeded: {message}")
        if status == 500 and ("capacity" in lowered or "out of host capacity" in lowered):
            return OciCapacityError(f"OCI out of host capacity: {message}")
        if status in (401, 404) or "notauthenticated" in code.lower():
            return OciAuthError(f"OCI authentication/authorization failed: {message}")
        return OciError(f"OCI API error ({status}): {message}")

    async def validate_credentials(self, creds: DecryptedOciCredentials) -> str:
        """Verify OCI API key or Instance Principal credentials."""
        async with self._semaphore:
            return await asyncio.to_thread(self._validate_credentials_sync, creds)

    def _validate_credentials_sync(self, creds: DecryptedOciCredentials) -> str:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        identity = oci.identity.IdentityClient(config, **kwargs)
        try:
            if creds.auth_mode == AuthMode.INSTANCE_PRINCIPAL:
                tenancy = identity.get_tenancy(creds.tenancy_ocid).data
                return f"instance-principal@{tenancy.name}"
            response = identity.get_user(creds.user_ocid)
            return str(response.data.name)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_availability_domains(self, creds: DecryptedOciCredentials) -> List[str]:
        """Return available Availability Domain names for the tenancy region."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_ads_sync, creds)

    def _list_ads_sync(self, creds: DecryptedOciCredentials) -> List[str]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        identity = oci.identity.IdentityClient(config, **kwargs)
        try:
            ads = identity.list_availability_domains(creds.tenancy_ocid).data
            return [str(ad.name) for ad in ads]
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_fault_domains(
        self, creds: DecryptedOciCredentials, availability_domain: str
    ) -> List[str]:
        """List Fault Domains inside a given Availability Domain."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._list_fault_domains_sync, creds, availability_domain
            )

    def _list_fault_domains_sync(
        self, creds: DecryptedOciCredentials, availability_domain: str
    ) -> List[str]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        identity = oci.identity.IdentityClient(config, **kwargs)
        try:
            fds = identity.list_fault_domains(
                compartment_id=creds.effective_compartment_id,
                availability_domain=availability_domain,
            ).data
            return [str(fd.name) for fd in fds]
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_shapes(
        self, creds: DecryptedOciCredentials, availability_domain: Optional[str] = None
    ) -> List[ShapeOption]:
        """Discover available compute shapes in the tenancy/AD."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_shapes_sync, creds, availability_domain)

    def _list_shapes_sync(
        self, creds: DecryptedOciCredentials, availability_domain: Optional[str]
    ) -> List[ShapeOption]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            params: dict[str, Any] = {"compartment_id": creds.tenancy_ocid}
            if availability_domain:
                params["availability_domain"] = availability_domain
            raw_shapes = compute.list_shapes(**params).data
            seen: set[str] = set()
            options: List[ShapeOption] = []
            for item in raw_shapes:
                name = str(item.shape)
                if name in seen:
                    continue
                seen.add(name)
                ocpu_opts = getattr(item, "ocpu_options", None)
                mem_opts = getattr(item, "memory_options", None)
                options.append(
                    ShapeOption(
                        shape=name,
                        is_flexible=name.endswith(".Flex"),
                        min_ocpus=float(getattr(ocpu_opts, "min", 1.0) or 1.0),
                        max_ocpus=float(getattr(ocpu_opts, "max", 2.0) or 2.0),
                        min_memory_gb=float(getattr(mem_opts, "min_in_g_bs", 1.0) or 1.0),
                        max_memory_gb=float(getattr(mem_opts, "max_in_g_bs", 12.0) or 12.0),
                        processor_description=str(getattr(item, "processor_description", "") or ""),
                    )
                )
            return options
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_images(
        self, creds: DecryptedOciCredentials, shape: str, limit: int = 8
    ) -> List[ImageOption]:
        """List compatible OS images for the selected compute shape."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_images_sync, creds, shape, limit)

    def _list_images_sync(
        self, creds: DecryptedOciCredentials, shape: str, limit: int
    ) -> List[ImageOption]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            raw_images = compute.list_images(
                compartment_id=creds.effective_compartment_id,
                shape=shape,
                sort_by="TIMECREATED",
                sort_order="DESC",
                limit=limit,
            ).data
            return [
                ImageOption(
                    image_id=str(img.id),
                    display_name=str(img.display_name),
                    operating_system=str(getattr(img, "operating_system", "Linux")),
                    operating_system_version=str(
                        getattr(img, "operating_system_version", "")
                    ),
                )
                for img in raw_images
            ]
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def find_latest_ubuntu_image(
        self, creds: DecryptedOciCredentials, shape: str
    ) -> Optional[str]:
        """Locate the newest compatible Ubuntu image OCID for the given shape."""
        async with self._semaphore:
            return await asyncio.to_thread(self._find_latest_image_sync, creds, shape)

    def _find_latest_image_sync(self, creds: DecryptedOciCredentials, shape: str) -> Optional[str]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            images = compute.list_images(
                compartment_id=creds.effective_compartment_id,
                operating_system="Canonical Ubuntu",
                shape=shape,
                sort_by="TIMECREATED",
                sort_order="DESC",
                limit=5,
            ).data
            return str(images[0].id) if images else None
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_subnets(self, creds: DecryptedOciCredentials) -> List[SubnetOption]:
        """List existing subnets in the tenancy root compartment."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_subnets_sync, creds)

    def _list_subnets_sync(self, creds: DecryptedOciCredentials) -> List[SubnetOption]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            raw_subnets = vnet.list_subnets(compartment_id=creds.effective_compartment_id).data
            return [
                SubnetOption(
                    subnet_id=str(s.id),
                    display_name=str(getattr(s, "display_name", s.id[-8:])),
                    cidr_block=str(getattr(s, "cidr_block", "")),
                    is_public=not bool(getattr(s, "prohibit_public_ip_on_vnic", True)),
                )
                for s in raw_subnets
            ]
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def ensure_public_subnet(self, creds: DecryptedOciCredentials) -> str:
        """Return an existing public subnet OCID or provision an Always Free VCN + Subnet."""
        async with self._semaphore:
            return await asyncio.to_thread(self._ensure_public_subnet_sync, creds)

    def _ensure_public_subnet_sync(self, creds: DecryptedOciCredentials) -> str:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            subnets = vnet.list_subnets(compartment_id=creds.effective_compartment_id).data
            for subnet in subnets:
                if not getattr(subnet, "prohibit_public_ip_on_vnic", True):
                    return str(subnet.id)

            vcn = vnet.create_vcn(
                oci.core.models.CreateVcnDetails(
                    cidr_block="10.0.0.0/16",
                    compartment_id=creds.effective_compartment_id,
                    display_name="oci-bot-free-vcn",
                    dns_label="ocibotvcn",
                )
            ).data

            igw = vnet.create_internet_gateway(
                oci.core.models.CreateInternetGatewayDetails(
                    compartment_id=creds.effective_compartment_id,
                    vcn_id=vcn.id,
                    is_enabled=True,
                    display_name="oci-bot-igw",
                )
            ).data

            route_tables = vnet.list_route_tables(
                compartment_id=creds.effective_compartment_id, vcn_id=vcn.id
            ).data
            if route_tables:
                vnet.update_route_table(
                    route_tables[0].id,
                    oci.core.models.UpdateRouteTableDetails(
                        route_rules=[
                            oci.core.models.RouteRule(
                                destination="0.0.0.0/0",
                                destination_type="CIDR_BLOCK",
                                network_entity_id=igw.id,
                            )
                        ]
                    ),
                )

            subnet = vnet.create_subnet(
                oci.core.models.CreateSubnetDetails(
                    cidr_block="10.0.0.0/24",
                    compartment_id=creds.effective_compartment_id,
                    vcn_id=vcn.id,
                    display_name="oci-bot-public-subnet",
                    prohibit_public_ip_on_vnic=False,
                )
            ).data
            return str(subnet.id)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_instances(self, creds: DecryptedOciCredentials) -> List[InstanceSummary]:
        """List all non-terminated compute instances in the tenancy root compartment."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_instances_sync, creds)

    def _list_instances_sync(self, creds: DecryptedOciCredentials) -> List[InstanceSummary]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            instances = compute.list_instances(compartment_id=creds.effective_compartment_id).data
            summaries: List[InstanceSummary] = []
            for inst in instances:
                if inst.lifecycle_state == "TERMINATED":
                    continue
                vnics = self._fetch_vnics_sync(compute, vnet, creds.tenancy_ocid, inst.id)
                primary = next((v for v in vnics if v.is_primary), vnics[0] if vnics else None)
                summaries.append(
                    InstanceSummary(
                        instance_id=str(inst.id),
                        display_name=str(inst.display_name),
                        lifecycle_state=str(inst.lifecycle_state),
                        shape=str(inst.shape),
                        availability_domain=str(inst.availability_domain),
                        region=creds.region,
                        public_ip=primary.public_ip if primary else None,
                        private_ip=primary.private_ip if primary else None,
                        time_created=str(getattr(inst, "time_created", "") or ""),
                    )
                )
            return summaries
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def get_instance(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> InstanceDetails:
        """Retrieve detailed metadata, shape config, and VNICs via OCI GetInstance."""
        async with self._semaphore:
            return await asyncio.to_thread(self._get_instance_sync, creds, instance_id)

    @staticmethod
    def _parse_oci_dt(raw: Any) -> Optional[datetime]:
        if raw is None:
            return None
        if isinstance(raw, datetime):
            return (
                raw.replace(tzinfo=timezone.utc)
                if raw.tzinfo is None
                else raw.astimezone(timezone.utc)
            )
        txt = str(raw).strip()
        if not txt:
            return None
        try:
            dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
            return (
                dt.replace(tzinfo=timezone.utc)
                if dt.tzinfo is None
                else dt.astimezone(timezone.utc)
            )
        except ValueError:
            return None

    def _detect_instance_start_time_sync(
        self,
        oci: Any,
        config: Dict[str, Any],
        kwargs: Dict[str, Any],
        inst: Any,
        now: Optional[datetime] = None,
    ) -> Tuple[Optional[str], str]:
        """Estimate the current RUNNING session start time via OCI Monitoring CpuUtilization."""
        if str(getattr(inst, "lifecycle_state", "")) != "RUNNING":
            return None, "created"
        now_dt = now or datetime.now(timezone.utc)
        created_dt = self._parse_oci_dt(getattr(inst, "time_created", None))
        retention_start = now_dt - timedelta(days=90)
        window_start = max(created_dt, retention_start) if created_dt else retention_start

        try:
            mon = oci.monitoring.MonitoringClient(config, **kwargs)

            def _fetch_points(
                resolution: str, start_t: datetime, end_t: datetime
            ) -> List[datetime]:
                if start_t >= end_t:
                    return []
                details = oci.monitoring.models.SummarizeMetricsDataDetails(
                    namespace="oci_computeagent",
                    query=f'CpuUtilization[{resolution}]{{resourceId = "{inst.id}"}}.mean()',
                    start_time=start_t,
                    end_time=end_t,
                )
                series = mon.summarize_metrics_data(
                    compartment_id=inst.compartment_id,
                    summarize_metrics_data_details=details,
                ).data or []
                pts: List[datetime] = []
                for item in series:
                    for dp in getattr(item, "aggregated_datapoints", None) or []:
                        ts = self._parse_oci_dt(getattr(dp, "timestamp", None))
                        if ts is not None:
                            pts.append(ts)
                pts.sort()
                return pts

            def _latest_run_start(pts: List[datetime], max_gap: timedelta) -> Optional[datetime]:
                if not pts:
                    return None
                for idx in range(len(pts) - 1, 0, -1):
                    if pts[idx] - pts[idx - 1] > max_gap:
                        return pts[idx]
                return pts[0]

            pts_1h = _fetch_points("1h", window_start, now_dt)
            if not pts_1h:
                pts_1m_recent = _fetch_points(
                    "1m", max(window_start, now_dt - timedelta(hours=2)), now_dt
                )
                run_1m = _latest_run_start(pts_1m_recent, timedelta(minutes=5))
                if run_1m is not None:
                    return run_1m.isoformat(), "monitoring"
                return None, "created"

            run_1h = _latest_run_start(pts_1h, timedelta(hours=2))
            if run_1h is None:
                return None, "created"
            has_gap_1h = any(
                pts_1h[idx] - pts_1h[idx - 1] > timedelta(hours=2)
                for idx in range(1, len(pts_1h))
            ) or (run_1h - window_start > timedelta(hours=2))

            # Check 1-minute resolution for the last 24h to catch short stop/starts or >5m reboots.
            pts_24h = _fetch_points("1m", max(window_start, now_dt - timedelta(hours=24)), now_dt)
            if pts_24h:
                for idx in range(len(pts_24h) - 1, 0, -1):
                    if pts_24h[idx] - pts_24h[idx - 1] > timedelta(minutes=5):
                        return pts_24h[idx].isoformat(), "monitoring"

            if has_gap_1h:
                refine_start = max(window_start, run_1h - timedelta(hours=2))
                refine_end = min(now_dt, run_1h + timedelta(hours=2))
                pts_1m = _fetch_points("1m", refine_start, refine_end)
                refined = _latest_run_start(pts_1m, timedelta(minutes=5)) or run_1h
                return refined.isoformat(), "monitoring"

            if created_dt and created_dt >= retention_start:
                return created_dt.isoformat(), "monitoring"
            return run_1h.isoformat(), "monitoring_90d_plus"
        except Exception as exc:
            logger.debug(
                "Could not detect monitoring uptime for %s: %s",
                getattr(inst, "id", ""),
                exc,
            )
            return None, "created"

    def _get_instance_sync(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> InstanceDetails:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            inst = compute.get_instance(instance_id).data
            vnics = self._fetch_vnics_sync(compute, vnet, inst.compartment_id, inst.id)
            shape_cfg = getattr(inst, "shape_config", None)
            metadata = dict(getattr(inst, "metadata", None) or {})

            image_id = getattr(inst, "image_id", None)
            if not image_id:
                src = getattr(inst, "source_details", None)
                image_id = getattr(src, "image_id", None)
            if not image_id:
                try:
                    bvas = compute.list_boot_volume_attachments(
                        inst.availability_domain,
                        inst.compartment_id,
                        instance_id=inst.id,
                    ).data
                    if bvas:
                        bv_id = getattr(bvas[0], "boot_volume_id", None)
                        if bv_id:
                            bs = oci.core.BlockstorageClient(config, **kwargs)
                            bv = bs.get_boot_volume(bv_id).data
                            image_id = getattr(bv, "image_id", None)
                except Exception as exc:
                    logger.debug("Could not resolve boot volume image for %s: %s", inst.id, exc)

            os_name: Optional[str] = None
            image_display_name: Optional[str] = None
            if image_id:
                try:
                    img = compute.get_image(str(image_id)).data
                    op_sys = str(getattr(img, "operating_system", "") or "").strip()
                    op_ver = str(getattr(img, "operating_system_version", "") or "").strip()
                    image_display_name = str(getattr(img, "display_name", "") or "").strip() or None
                    if op_sys and op_ver:
                        os_name = f"{op_sys} {op_ver}"
                    elif op_sys:
                        os_name = op_sys
                    elif image_display_name:
                        os_name = image_display_name
                except Exception as exc:
                    logger.debug("Could not resolve image %s for %s: %s", image_id, inst.id, exc)

            default_ssh_user = resolve_default_ssh_user(
                operating_system=os_name,
                image_display_name=image_display_name,
                metadata=metadata,
            )
            last_started_at, uptime_source = self._detect_instance_start_time_sync(
                oci, config, kwargs, inst
            )
            tc_dt = self._parse_oci_dt(getattr(inst, "time_created", None))
            time_created_str = (
                tc_dt.isoformat()
                if tc_dt
                else str(getattr(inst, "time_created", "") or "")
            )

            return InstanceDetails(
                instance_id=str(inst.id),
                display_name=str(inst.display_name),
                compartment_id=str(inst.compartment_id),
                lifecycle_state=str(inst.lifecycle_state),
                shape=str(inst.shape),
                ocpus=getattr(shape_cfg, "ocpus", None),
                memory_gb=getattr(shape_cfg, "memory_in_gbs", None),
                availability_domain=str(inst.availability_domain),
                fault_domain=getattr(inst, "fault_domain", None),
                region=creds.region,
                time_created=time_created_str,
                freeform_tags=dict(getattr(inst, "freeform_tags", None) or {}),
                metadata=metadata,
                vnics=vnics,
                os_name=os_name,
                default_ssh_user=default_ssh_user,
                last_started_at=last_started_at,
                uptime_source=uptime_source,
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def get_instance_performance(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        compartment_id: str,
        *,
        window_minutes: int = 60,
        window_label: str = "1h",
    ) -> InstancePerformanceMetrics:
        """Fetch CPU, Memory, Load, Network, and Disk metrics from OCI Monitoring."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._get_instance_performance_sync,
                creds,
                instance_id,
                compartment_id,
                window_minutes,
                window_label,
            )

    def _get_instance_performance_sync(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        compartment_id: str,
        window_minutes: int,
        window_label: str,
    ) -> InstancePerformanceMetrics:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        mon = oci.monitoring.MonitoringClient(config, **kwargs)
        end_dt = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(minutes=max(5, window_minutes))
        res = "1m" if window_minutes <= 60 else ("5m" if window_minutes <= 360 else "1h")

        def _query_stats(
            metric_name: str, stat: str = "mean()"
        ) -> tuple[Optional[float], Optional[float], Optional[float], int]:
            details = oci.monitoring.models.SummarizeMetricsDataDetails(
                namespace="oci_computeagent",
                query=f'{metric_name}[{res}]{{resourceId = "{instance_id}"}}.{stat}',
                start_time=start_dt,
                end_time=end_dt,
            )
            try:
                rows = mon.summarize_metrics_data(
                    compartment_id=compartment_id,
                    summarize_metrics_data_details=details,
                ).data
            except oci.exceptions.ServiceError as exc:
                if getattr(exc, "status", None) in (401, 403):
                    raise self._translate_service_error(exc) from exc
                return None, None, None, 0
            points: List[tuple[datetime, float]] = []
            for series in rows or []:
                for dp in getattr(series, "aggregated_datapoints", None) or []:
                    val = getattr(dp, "value", None)
                    ts = getattr(dp, "timestamp", None)
                    if val is not None and ts is not None:
                        points.append((ts, float(val)))
            if not points:
                return None, None, None, 0
            points.sort(key=lambda item: item[0])
            vals = [v for _, v in points]
            return vals[-1], sum(vals) / len(vals), max(vals), len(vals)

        cpu_cur, cpu_avg, cpu_max, cpu_n = _query_stats("CpuUtilization")
        mem_cur, mem_avg, mem_max, mem_n = _query_stats("MemoryUtilization")
        load_cur, _, _, load_n = _query_stats("LoadAverage")
        net_in_cur, _, _, _ = _query_stats("NetworksBytesIn", "rate()")
        net_out_cur, _, _, _ = _query_stats("NetworksBytesOut", "rate()")
        disk_r_cur, _, _, _ = _query_stats("DiskBytesRead", "rate()")
        disk_w_cur, _, _, _ = _query_stats("DiskBytesWritten", "rate()")

        samples = max(cpu_n, mem_n, load_n)
        note = None
        if samples == 0:
            note = (
                "No OCI Monitoring datapoints found for this window "
                "(instance may be stopped or Monitoring Agent is disabled)."
            )

        return InstancePerformanceMetrics(
            instance_id=instance_id,
            window_label=window_label,
            cpu_current=cpu_cur,
            cpu_avg=cpu_avg,
            cpu_max=cpu_max,
            memory_current=mem_cur,
            memory_avg=mem_avg,
            memory_max=mem_max,
            load_avg=load_cur,
            net_in_kbps=(net_in_cur / 1024.0) if net_in_cur is not None else None,
            net_out_kbps=(net_out_cur / 1024.0) if net_out_cur is not None else None,
            disk_read_kbps=(disk_r_cur / 1024.0) if disk_r_cur is not None else None,
            disk_write_kbps=(disk_w_cur / 1024.0) if disk_w_cur is not None else None,
            sample_count=samples,
            note=note,
        )

    async def update_instance(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        *,
        display_name: Optional[str] = None,
        freeform_tags: Optional[Dict[str, str]] = None,
    ) -> None:
        """Update an instance's display name or freeform tags via UpdateInstance."""
        async with self._semaphore:
            await asyncio.to_thread(
                self._update_instance_sync, creds, instance_id, display_name, freeform_tags
            )

    def _update_instance_sync(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        display_name: Optional[str],
        freeform_tags: Optional[Dict[str, str]],
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            details = oci.core.models.UpdateInstanceDetails(
                display_name=display_name,
                freeform_tags=freeform_tags,
            )
            compute.update_instance(instance_id, details)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def change_compartment(
        self, creds: DecryptedOciCredentials, instance_id: str, compartment_id: str
    ) -> None:
        """Move an instance to another OCI compartment."""
        async with self._semaphore:
            await asyncio.to_thread(
                self._change_compartment_sync, creds, instance_id, compartment_id
            )

    def _change_compartment_sync(
        self, creds: DecryptedOciCredentials, instance_id: str, compartment_id: str
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            compute.change_instance_compartment(
                instance_id,
                oci.core.models.ChangeInstanceCompartmentDetails(compartment_id=compartment_id),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def get_work_request(
        self, creds: DecryptedOciCredentials, work_request_id: str
    ) -> WorkRequestStatus:
        """Inspect asynchronous OCI Work Request progress."""
        async with self._semaphore:
            return await asyncio.to_thread(self._get_work_request_sync, creds, work_request_id)

    def _get_work_request_sync(
        self, creds: DecryptedOciCredentials, work_request_id: str
    ) -> WorkRequestStatus:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        wr_client = oci.work_requests.WorkRequestClient(config, **kwargs)
        try:
            wr = wr_client.get_work_request(work_request_id).data
            return WorkRequestStatus(
                work_request_id=str(wr.id),
                operation_type=str(wr.operation_type),
                status=str(wr.status),
                percent_complete=float(wr.percent_complete or 0.0),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_vnics(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> List[VnicInfo]:
        """List all attached VNICs and IP addresses for an instance."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_vnics_sync, creds, instance_id)

    def _list_vnics_sync(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> List[VnicInfo]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        return self._fetch_vnics_sync(compute, vnet, creds.tenancy_ocid, instance_id)

    @staticmethod
    def _fetch_vnics_sync(
        compute: Any, vnet: Any, compartment_id: str, instance_id: str
    ) -> List[VnicInfo]:
        """Resolve attached VNICs and their public/private IPs."""
        vnics: List[VnicInfo] = []
        try:
            attachments = compute.list_vnic_attachments(
                compartment_id=compartment_id, instance_id=instance_id
            ).data
            for att in attachments:
                if att.lifecycle_state == "ATTACHED" and att.vnic_id:
                    vnic = vnet.get_vnic(att.vnic_id).data
                    vnics.append(
                        VnicInfo(
                            vnic_id=str(vnic.id),
                            attachment_id=str(att.id),
                            display_name=str(getattr(vnic, "display_name", "vnic")),
                            private_ip=getattr(vnic, "private_ip", None),
                            public_ip=getattr(vnic, "public_ip", None),
                            is_primary=bool(getattr(vnic, "is_primary", False)),
                        )
                    )
        except Exception:
            return []
        return vnics

    async def attach_vnic(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        subnet_id: str,
        *,
        display_name: str = "secondary-vnic",
        assign_public_ip: bool = True,
    ) -> str:
        """Attach a secondary VNIC to a running or stopped instance."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._attach_vnic_sync,
                creds,
                instance_id,
                subnet_id,
                display_name,
                assign_public_ip,
            )

    def _attach_vnic_sync(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        subnet_id: str,
        display_name: str,
        assign_public_ip: bool,
    ) -> str:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            attachment = compute.attach_vnic(
                oci.core.models.AttachVnicDetails(
                    instance_id=instance_id,
                    create_vnic_details=oci.core.models.CreateVnicDetails(
                        subnet_id=subnet_id,
                        display_name=display_name,
                        assign_public_ip=assign_public_ip,
                    ),
                )
            ).data
            return str(attachment.id)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def detach_vnic(
        self, creds: DecryptedOciCredentials, vnic_attachment_id: str
    ) -> None:
        """Detach a secondary VNIC attachment from an instance."""
        async with self._semaphore:
            await asyncio.to_thread(self._detach_vnic_sync, creds, vnic_attachment_id)

    def _detach_vnic_sync(
        self, creds: DecryptedOciCredentials, vnic_attachment_id: str
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            compute.detach_vnic(vnic_attachment_id)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def create_console_connection(
        self, creds: DecryptedOciCredentials, instance_id: str, ssh_public_key: str
    ) -> ConsoleConnectionInfo:
        """Create a serial console connection for emergency instance debugging."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._create_console_connection_sync, creds, instance_id, ssh_public_key
            )

    def _create_console_connection_sync(
        self, creds: DecryptedOciCredentials, instance_id: str, ssh_public_key: str
    ) -> ConsoleConnectionInfo:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            conn = compute.create_instance_console_connection(
                oci.core.models.CreateInstanceConsoleConnectionDetails(
                    instance_id=instance_id,
                    public_key=ssh_public_key,
                )
            ).data
            return ConsoleConnectionInfo(
                connection_id=str(conn.id),
                connection_string=str(conn.connection_string),
                fingerprint=str(conn.fingerprint),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def perform_instance_action(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        action: InstanceAction,
        *,
        preserve_boot_volume: bool = False,
    ) -> None:
        """Execute a lifecycle action (START, STOP, SOFTSTOP, RESET, TERMINATE)."""
        async with self._semaphore:
            await asyncio.to_thread(
                self._perform_action_sync, creds, instance_id, action, preserve_boot_volume
            )

    def _perform_action_sync(
        self,
        creds: DecryptedOciCredentials,
        instance_id: str,
        action: InstanceAction,
        preserve_boot_volume: bool,
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            if action == InstanceAction.TERMINATE:
                compute.terminate_instance(
                    instance_id, preserve_boot_volume=preserve_boot_volume
                )
            else:
                compute.instance_action(instance_id, action.value)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def launch_instance(
        self,
        creds: DecryptedOciCredentials,
        *,
        availability_domain: str,
        shape: str,
        ocpus: float,
        memory_gb: float,
        boot_volume_gb: int,
        image_id: str,
        subnet_id: str,
        ssh_public_key: str,
        display_name: str,
        advanced: Optional[AdvancedLaunchOptions] = None,
    ) -> Tuple[str, Optional[str]]:
        """Provision a compute instance with optional burstable/shielded/metadata settings."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._launch_instance_sync,
                creds,
                availability_domain,
                shape,
                ocpus,
                memory_gb,
                boot_volume_gb,
                image_id,
                subnet_id,
                ssh_public_key,
                display_name,
                advanced,
            )

    def _launch_instance_sync(
        self,
        creds: DecryptedOciCredentials,
        availability_domain: str,
        shape: str,
        ocpus: float,
        memory_gb: float,
        boot_volume_gb: int,
        image_id: str,
        subnet_id: str,
        ssh_public_key: str,
        display_name: str,
        advanced: Optional[AdvancedLaunchOptions],
    ) -> Tuple[str, Optional[str]]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)

        adv = advanced or AdvancedLaunchOptions()
        shape_config = None
        if shape.endswith(".Flex"):
            shape_cfg_kwargs: Dict[str, Any] = {"ocpus": ocpus, "memory_in_gbs": memory_gb}
            if adv.baseline_ocpu_utilization is not None:
                shape_cfg_kwargs["baseline_ocpu_utilization"] = adv.baseline_ocpu_utilization.value
            shape_config = oci.core.models.LaunchInstanceShapeConfigDetails(**shape_cfg_kwargs)

        platform_config = None
        if adv.is_shielded or adv.is_confidential:
            platform_config = oci.core.models.AmdVmPlatformConfig(
                is_secure_boot_enabled=adv.is_shielded,
                is_measured_boot_enabled=adv.is_shielded,
                is_trusted_platform_module_enabled=adv.is_shielded,
                is_memory_encryption_enabled=adv.is_confidential,
            )

        metadata = {"ssh_authorized_keys": ssh_public_key, **adv.custom_metadata}
        launch_details = oci.core.models.LaunchInstanceDetails(
            availability_domain=availability_domain,
            fault_domain=adv.fault_domain,
            compartment_id=creds.effective_compartment_id,
            display_name=display_name,
            shape=shape,
            shape_config=shape_config,
            platform_config=platform_config,
            capacity_reservation_id=adv.capacity_reservation_id,
            ipxe_script=adv.ipxe_script,
            instance_options=oci.core.models.InstanceOptions(
                are_legacy_imds_endpoints_disabled=adv.disable_legacy_imds
            ),
            create_vnic_details=oci.core.models.CreateVnicDetails(
                subnet_id=subnet_id, assign_public_ip=True
            ),
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                source_type="image",
                image_id=image_id,
                boot_volume_size_in_gbs=boot_volume_gb,
            ),
            metadata=metadata,
        )
        try:
            instance = compute.launch_instance(launch_details).data
            vnics = self._fetch_vnics_sync(compute, vnet, creds.tenancy_ocid, instance.id)
            public_ip = vnics[0].public_ip if vnics else None
            return str(instance.id), public_ip
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    # ------------------------------------------------------------------
    # Security List Management
    # ------------------------------------------------------------------
    async def get_instance_security_list(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> SecurityListSummary:
        """Fetch the primary Security List and its ingress rules for an instance."""
        return await asyncio.to_thread(
            self._get_instance_security_list_sync, creds, instance_id
        )

    def _get_instance_security_list_sync(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> SecurityListSummary:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            atts = compute.list_vnic_attachments(
                compartment_id=creds.effective_compartment_id, instance_id=instance_id
            ).data
            if not atts:
                raise OciError("No VNICs attached to this instance.")
            vnic = vnet.get_vnic(atts[0].vnic_id).data
            subnet = vnet.get_subnet(vnic.subnet_id).data
            sec_ids = list(subnet.security_list_ids or [])
            if not sec_ids:
                raise OciError("No Security List attached to this subnet.")
            sl = vnet.get_security_list(sec_ids[0]).data
            def _parse_rules(raw_list: Any, direction: str) -> List[SecurityRuleInfo]:
                parsed: List[SecurityRuleInfo] = []
                for idx, r in enumerate(raw_list or []):
                    p_min: Optional[int] = None
                    p_max: Optional[int] = None
                    if getattr(r, "tcp_options", None) and r.tcp_options.destination_port_range:
                        p_min = r.tcp_options.destination_port_range.min
                        p_max = r.tcp_options.destination_port_range.max
                    elif getattr(r, "udp_options", None) and r.udp_options.destination_port_range:
                        p_min = r.udp_options.destination_port_range.min
                        p_max = r.udp_options.destination_port_range.max
                    cidr_val = (
                        getattr(r, "source", None)
                        if direction == "INGRESS"
                        else getattr(r, "destination", None)
                    )
                    parsed.append(
                        SecurityRuleInfo(
                            direction=direction,
                            protocol=str(r.protocol),
                            cidr=str(cidr_val or ""),
                            port_min=p_min,
                            port_max=p_max,
                            description=str(getattr(r, "description", "") or ""),
                            index=idx,
                        )
                    )
                return parsed

            return SecurityListSummary(
                security_list_id=str(sl.id),
                display_name=str(sl.display_name),
                subnet_id=str(subnet.id),
                ingress_rules=_parse_rules(sl.ingress_security_rules, "INGRESS"),
                egress_rules=_parse_rules(getattr(sl, "egress_security_rules", []), "EGRESS"),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def add_security_ingress_rule(
        self,
        creds: DecryptedOciCredentials,
        security_list_id: str,
        *,
        protocol: str,
        cidr: str,
        port_min: Optional[int],
        port_max: Optional[int],
        description: str = "Added via TeleOCI",
    ) -> None:
        """Append an ingress rule to an OCI Security List."""
        await asyncio.to_thread(
            self._add_security_ingress_rule_sync,
            creds,
            security_list_id,
            protocol,
            cidr,
            port_min,
            port_max,
            description,
        )

    def _add_security_ingress_rule_sync(
        self,
        creds: DecryptedOciCredentials,
        security_list_id: str,
        protocol: str,
        cidr: str,
        port_min: Optional[int],
        port_max: Optional[int],
        description: str,
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            sl = vnet.get_security_list(security_list_id).data
            rules = list(sl.ingress_security_rules or [])
            tcp_opts = None
            udp_opts = None
            if protocol == "6" and port_min is not None:
                tcp_opts = oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(
                        min=port_min, max=port_max or port_min
                    )
                )
            elif protocol == "17" and port_min is not None:
                udp_opts = oci.core.models.UdpOptions(
                    destination_port_range=oci.core.models.PortRange(
                        min=port_min, max=port_max or port_min
                    )
                )
            rules.append(
                oci.core.models.IngressSecurityRule(
                    protocol=protocol,
                    source=cidr,
                    source_type="CIDR_BLOCK",
                    is_stateless=False,
                    tcp_options=tcp_opts,
                    udp_options=udp_opts,
                    description=description,
                )
            )
            vnet.update_security_list(
                security_list_id,
                oci.core.models.UpdateSecurityListDetails(ingress_security_rules=rules),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def remove_security_ingress_rule(
        self, creds: DecryptedOciCredentials, security_list_id: str, rule_index: int
    ) -> None:
        """Remove an ingress rule by index from an OCI Security List."""
        await asyncio.to_thread(
            self._remove_security_ingress_rule_sync, creds, security_list_id, rule_index
        )

    def _remove_security_ingress_rule_sync(
        self, creds: DecryptedOciCredentials, security_list_id: str, rule_index: int
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            sl = vnet.get_security_list(security_list_id).data
            rules = list(sl.ingress_security_rules or [])
            if rule_index < 0 or rule_index >= len(rules):
                raise OciError("Security rule index out of range.")
            rules.pop(rule_index)
            vnet.update_security_list(
                security_list_id,
                oci.core.models.UpdateSecurityListDetails(ingress_security_rules=rules),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def add_security_rule(
        self,
        creds: DecryptedOciCredentials,
        security_list_id: str,
        *,
        direction: str,
        protocol: str,
        cidr: str,
        port_min: Optional[int],
        port_max: Optional[int],
        description: str = "Added via TeleOCI",
    ) -> None:
        """Append an INGRESS or EGRESS rule to an OCI Security List."""
        if direction.upper() == "INGRESS":
            await self.add_security_ingress_rule(
                creds,
                security_list_id,
                protocol=protocol,
                cidr=cidr,
                port_min=port_min,
                port_max=port_max,
                description=description,
            )
            return
        await asyncio.to_thread(
            self._add_security_egress_rule_sync,
            creds,
            security_list_id,
            protocol,
            cidr,
            port_min,
            port_max,
            description,
        )

    def _add_security_egress_rule_sync(
        self,
        creds: DecryptedOciCredentials,
        security_list_id: str,
        protocol: str,
        cidr: str,
        port_min: Optional[int],
        port_max: Optional[int],
        description: str,
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            sl = vnet.get_security_list(security_list_id).data
            rules = list(getattr(sl, "egress_security_rules", None) or [])
            tcp_opts = None
            udp_opts = None
            if protocol == "6" and port_min is not None:
                tcp_opts = oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(
                        min=port_min, max=port_max or port_min
                    )
                )
            elif protocol == "17" and port_min is not None:
                udp_opts = oci.core.models.UdpOptions(
                    destination_port_range=oci.core.models.PortRange(
                        min=port_min, max=port_max or port_min
                    )
                )
            rules.append(
                oci.core.models.EgressSecurityRule(
                    protocol=protocol,
                    destination=cidr,
                    destination_type="CIDR_BLOCK",
                    is_stateless=False,
                    tcp_options=tcp_opts,
                    udp_options=udp_opts,
                    description=description,
                )
            )
            vnet.update_security_list(
                security_list_id,
                oci.core.models.UpdateSecurityListDetails(egress_security_rules=rules),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def remove_security_rule(
        self,
        creds: DecryptedOciCredentials,
        security_list_id: str,
        direction: str,
        rule_index: int,
    ) -> None:
        """Remove an INGRESS or EGRESS rule by index from an OCI Security List."""
        if direction.upper() == "INGRESS":
            await self.remove_security_ingress_rule(creds, security_list_id, rule_index)
            return
        await asyncio.to_thread(
            self._remove_security_egress_rule_sync, creds, security_list_id, rule_index
        )

    def _remove_security_egress_rule_sync(
        self, creds: DecryptedOciCredentials, security_list_id: str, rule_index: int
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            sl = vnet.get_security_list(security_list_id).data
            rules = list(getattr(sl, "egress_security_rules", None) or [])
            if rule_index < 0 or rule_index >= len(rules):
                raise OciError("Security rule index out of range.")
            rules.pop(rule_index)
            vnet.update_security_list(
                security_list_id,
                oci.core.models.UpdateSecurityListDetails(egress_security_rules=rules),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    # ------------------------------------------------------------------
    # Rotate Ephemeral Public IP
    # ------------------------------------------------------------------
    async def rotate_vnic_public_ip(
        self, creds: DecryptedOciCredentials, vnic_id: str
    ) -> str:
        """Replace the ephemeral public IP on a VNIC with a freshly allocated one."""
        return await asyncio.to_thread(self._rotate_vnic_public_ip_sync, creds, vnic_id)

    def _rotate_vnic_public_ip_sync(
        self, creds: DecryptedOciCredentials, vnic_id: str
    ) -> str:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            priv_ips = vnet.list_private_ips(vnic_id=vnic_id).data
            if not priv_ips:
                raise OciError("No private IP found on VNIC.")
            primary_priv = next(
                (p for p in priv_ips if getattr(p, "is_primary", False)), priv_ips[0]
            )
            target_comp = (
                getattr(primary_priv, "compartment_id", None) or creds.effective_compartment_id
            )
            try:
                existing_pub = vnet.get_public_ip_by_private_ip_id(
                    oci.core.models.GetPublicIpByPrivateIpIdDetails(
                        private_ip_id=primary_priv.id
                    )
                ).data
                if getattr(existing_pub, "lifetime", "") == "RESERVED":
                    raise OciError("Cannot auto-rotate a RESERVED public IP.")
                target_comp = getattr(existing_pub, "compartment_id", None) or target_comp
                vnet.delete_public_ip(existing_pub.id)
            except oci.exceptions.ServiceError as exc:
                if exc.status != 404:
                    raise

            created = vnet.create_public_ip(
                oci.core.models.CreatePublicIpDetails(
                    compartment_id=target_comp,
                    lifetime="EPHEMERAL",
                    private_ip_id=primary_priv.id,
                )
            ).data
            return str(created.ip_address)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    # ------------------------------------------------------------------
    # Boot & Block Volumes + 200 GB Quota + Backups
    # ------------------------------------------------------------------
    async def list_instance_volumes(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> Tuple[List[VolumeInfo], int]:
        """List attached boot/block volumes and total compartment storage used (GB)."""
        return await asyncio.to_thread(self._list_instance_volumes_sync, creds, instance_id)

    def _list_instance_volumes_sync(
        self, creds: DecryptedOciCredentials, instance_id: str
    ) -> Tuple[List[VolumeInfo], int]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        block = oci.core.BlockstorageClient(config, **kwargs)
        try:
            inst = compute.get_instance(instance_id).data
            ad = inst.availability_domain
            vols: List[VolumeInfo] = []

            boot_atts = compute.list_boot_volume_attachments(
                availability_domain=ad,
                compartment_id=creds.effective_compartment_id,
                instance_id=instance_id,
            ).data
            for ba in boot_atts:
                if getattr(ba, "lifecycle_state", "") == "DETACHED":
                    continue
                bv = block.get_boot_volume(ba.boot_volume_id).data
                vols.append(
                    VolumeInfo(
                        volume_id=str(bv.id),
                        display_name=str(bv.display_name),
                        size_gb=int(bv.size_in_gbs or 0),
                        lifecycle_state=str(bv.lifecycle_state),
                        is_boot=True,
                        attachment_id=str(ba.id),
                    )
                )

            vol_atts = compute.list_volume_attachments(
                compartment_id=creds.effective_compartment_id, instance_id=instance_id
            ).data
            for va in vol_atts:
                if getattr(va, "lifecycle_state", "") == "DETACHED":
                    continue
                v = block.get_volume(va.volume_id).data
                vols.append(
                    VolumeInfo(
                        volume_id=str(v.id),
                        display_name=str(v.display_name),
                        size_gb=int(v.size_in_gbs or 0),
                        lifecycle_state=str(v.lifecycle_state),
                        is_boot=False,
                        attachment_id=str(va.id),
                    )
                )

            total_gb = 0
            for bv in block.list_boot_volumes(
                availability_domain=ad, compartment_id=creds.effective_compartment_id
            ).data:
                if getattr(bv, "lifecycle_state", "") not in ("TERMINATED", "TERMINATING"):
                    total_gb += int(bv.size_in_gbs or 0)
            for v in block.list_volumes(compartment_id=creds.effective_compartment_id).data:
                if getattr(v, "lifecycle_state", "") not in ("TERMINATED", "TERMINATING"):
                    total_gb += int(v.size_in_gbs or 0)
            return vols, total_gb
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_volume_backups(
        self, creds: DecryptedOciCredentials, volume_id: str, is_boot: bool
    ) -> List[VolumeBackupInfo]:
        """List backups for a boot or block volume."""
        return await asyncio.to_thread(
            self._list_volume_backups_sync, creds, volume_id, is_boot
        )

    def _list_volume_backups_sync(
        self, creds: DecryptedOciCredentials, volume_id: str, is_boot: bool
    ) -> List[VolumeBackupInfo]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        block = oci.core.BlockstorageClient(config, **kwargs)
        try:
            items = (
                block.list_boot_volume_backups(
                    compartment_id=creds.effective_compartment_id, boot_volume_id=volume_id
                ).data
                if is_boot
                else block.list_volume_backups(
                    compartment_id=creds.effective_compartment_id, volume_id=volume_id
                ).data
            )
            res: List[VolumeBackupInfo] = []
            for b in items:
                if getattr(b, "lifecycle_state", "") in ("TERMINATED", "TERMINATING"):
                    continue
                res.append(
                    VolumeBackupInfo(
                        backup_id=str(b.id),
                        volume_id=volume_id,
                        display_name=str(b.display_name),
                        size_gb=int(getattr(b, "size_in_gbs", 0) or 0),
                        lifecycle_state=str(b.lifecycle_state),
                        is_boot=is_boot,
                        created_at=getattr(b, "time_created", datetime.now(timezone.utc)),
                    )
                )
            return res
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def create_volume_backup(
        self,
        creds: DecryptedOciCredentials,
        volume_id: str,
        is_boot: bool,
        display_name: str,
    ) -> VolumeBackupInfo:
        """Create an incremental backup of a boot or block volume."""
        return await asyncio.to_thread(
            self._create_volume_backup_sync, creds, volume_id, is_boot, display_name
        )

    def _create_volume_backup_sync(
        self,
        creds: DecryptedOciCredentials,
        volume_id: str,
        is_boot: bool,
        display_name: str,
    ) -> VolumeBackupInfo:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        block = oci.core.BlockstorageClient(config, **kwargs)
        try:
            if is_boot:
                b = block.create_boot_volume_backup(
                    oci.core.models.CreateBootVolumeBackupDetails(
                        boot_volume_id=volume_id,
                        display_name=display_name,
                        type="INCREMENTAL",
                    )
                ).data
            else:
                b = block.create_volume_backup(
                    oci.core.models.CreateVolumeBackupDetails(
                        volume_id=volume_id,
                        display_name=display_name,
                        type="INCREMENTAL",
                    )
                ).data
            return VolumeBackupInfo(
                backup_id=str(b.id),
                volume_id=volume_id,
                display_name=str(b.display_name),
                size_gb=int(getattr(b, "size_in_gbs", 0) or 0),
                lifecycle_state=str(b.lifecycle_state),
                is_boot=is_boot,
                created_at=getattr(b, "time_created", datetime.now(timezone.utc)),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def delete_volume_backup(
        self, creds: DecryptedOciCredentials, backup_id: str, is_boot: bool
    ) -> None:
        """Delete a boot or block volume backup."""
        await asyncio.to_thread(self._delete_volume_backup_sync, creds, backup_id, is_boot)

    def _delete_volume_backup_sync(
        self, creds: DecryptedOciCredentials, backup_id: str, is_boot: bool
    ) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        block = oci.core.BlockstorageClient(config, **kwargs)
        try:
            if is_boot:
                block.delete_boot_volume_backup(backup_id)
            else:
                block.delete_volume_backup(backup_id)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    # ------------------------------------------------------------------
    # Compartments & VCN Management
    # ------------------------------------------------------------------
    async def list_compartments(self, creds: DecryptedOciCredentials) -> List[CompartmentInfo]:
        """List root tenancy and accessible active sub-compartments."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_compartments_sync, creds)

    def _list_compartments_sync(self, creds: DecryptedOciCredentials) -> List[CompartmentInfo]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        identity = oci.identity.IdentityClient(config, **kwargs)
        try:
            tenancy = identity.get_tenancy(creds.tenancy_ocid).data
            results = [
                CompartmentInfo(
                    compartment_id=creds.tenancy_ocid,
                    name=f"{getattr(tenancy, 'name', 'root')} (Root)",
                    description="Tenancy Root Compartment",
                    lifecycle_state="ACTIVE",
                )
            ]
            subs = identity.list_compartments(
                compartment_id=creds.tenancy_ocid,
                compartment_id_in_subtree=True,
                access_level="ACCESSIBLE",
            ).data
            for c in subs:
                if getattr(c, "lifecycle_state", "") == "ACTIVE":
                    results.append(
                        CompartmentInfo(
                            compartment_id=str(c.id),
                            name=str(c.name),
                            description=str(getattr(c, "description", "") or ""),
                            lifecycle_state="ACTIVE",
                        )
                    )
            return results
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def list_vcns(self, creds: DecryptedOciCredentials) -> List[VcnInfo]:
        """List VCNs in the active compartment."""
        async with self._semaphore:
            return await asyncio.to_thread(self._list_vcns_sync, creds)

    def _list_vcns_sync(self, creds: DecryptedOciCredentials) -> List[VcnInfo]:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            vcns = vnet.list_vcns(compartment_id=creds.effective_compartment_id).data
            return [
                VcnInfo(
                    vcn_id=str(v.id),
                    display_name=str(v.display_name),
                    cidr_block=str(getattr(v, "cidr_block", "")),
                    lifecycle_state=str(getattr(v, "lifecycle_state", "AVAILABLE")),
                )
                for v in vcns
            ]
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def delete_vcn(self, creds: DecryptedOciCredentials, vcn_id: str) -> None:
        """Delete an empty VCN."""
        async with self._semaphore:
            await asyncio.to_thread(self._delete_vcn_sync, creds, vcn_id)

    def _delete_vcn_sync(self, creds: DecryptedOciCredentials, vcn_id: str) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        try:
            vnet.delete_vcn(vcn_id)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def create_vcn(
        self,
        creds: DecryptedOciCredentials,
        display_name: str,
        cidr_block: str = "10.0.0.0/16",
        create_public_subnet: bool = True,
    ) -> VcnInfo:
        """Create a VCN (and optional Internet Gateway + Public Subnet) in active compartment."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._create_vcn_sync, creds, display_name, cidr_block, create_public_subnet
            )

    def _create_vcn_sync(
        self,
        creds: DecryptedOciCredentials,
        display_name: str,
        cidr_block: str,
        create_public_subnet: bool,
    ) -> VcnInfo:
        import ipaddress

        import oci

        config, kwargs = self._build_client_kwargs(creds)
        vnet = oci.core.VirtualNetworkClient(config, **kwargs)
        comp_id = creds.effective_compartment_id
        try:
            vcn = vnet.create_vcn(
                oci.core.models.CreateVcnDetails(
                    cidr_block=cidr_block,
                    compartment_id=comp_id,
                    display_name=display_name,
                )
            ).data
            if create_public_subnet:
                igw = vnet.create_internet_gateway(
                    oci.core.models.CreateInternetGatewayDetails(
                        compartment_id=comp_id,
                        vcn_id=vcn.id,
                        is_enabled=True,
                        display_name=f"{display_name}-igw",
                    )
                ).data
                vnet.update_route_table(
                    vcn.default_route_table_id,
                    oci.core.models.UpdateRouteTableDetails(
                        route_rules=[
                            oci.core.models.RouteRule(
                                cidr_block="0.0.0.0/0",
                                network_entity_id=igw.id,
                            )
                        ]
                    ),
                )
                net = ipaddress.ip_network(cidr_block, strict=False)
                sub_cidr = str(next(net.subnets(new_prefix=min(24, max(net.prefixlen, 24)))))
                vnet.create_subnet(
                    oci.core.models.CreateSubnetDetails(
                        cidr_block=sub_cidr,
                        compartment_id=comp_id,
                        vcn_id=vcn.id,
                        display_name=f"{display_name}-public",
                        prohibit_public_ip_on_vnic=False,
                    )
                )
            return VcnInfo(
                vcn_id=str(vcn.id),
                display_name=str(vcn.display_name),
                cidr_block=str(getattr(vcn, "cidr_block", cidr_block)),
                lifecycle_state=str(getattr(vcn, "lifecycle_state", "AVAILABLE")),
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def resize_volume(
        self, creds: DecryptedOciCredentials, volume_id: str, is_boot: bool, new_size_gb: int
    ) -> VolumeInfo:
        """Expand a boot or block volume to a larger size (GB)."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._resize_volume_sync, creds, volume_id, is_boot, new_size_gb
            )

    def _resize_volume_sync(
        self, creds: DecryptedOciCredentials, volume_id: str, is_boot: bool, new_size_gb: int
    ) -> VolumeInfo:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        block = oci.core.BlockstorageClient(config, **kwargs)
        try:
            if is_boot:
                v = block.update_boot_volume(
                    volume_id,
                    oci.core.models.UpdateBootVolumeDetails(size_in_gbs=new_size_gb),
                ).data
            else:
                v = block.update_volume(
                    volume_id,
                    oci.core.models.UpdateVolumeDetails(size_in_gbs=new_size_gb),
                ).data
            return VolumeInfo(
                volume_id=str(v.id),
                display_name=str(v.display_name),
                size_gb=int(v.size_in_gbs or new_size_gb),
                lifecycle_state=str(v.lifecycle_state),
                is_boot=is_boot,
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def rename_volume(
        self, creds: DecryptedOciCredentials, volume_id: str, is_boot: bool, new_name: str
    ) -> VolumeInfo:
        """Rename a boot or block volume."""
        async with self._semaphore:
            return await asyncio.to_thread(
                self._rename_volume_sync, creds, volume_id, is_boot, new_name
            )

    def _rename_volume_sync(
        self, creds: DecryptedOciCredentials, volume_id: str, is_boot: bool, new_name: str
    ) -> VolumeInfo:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        block = oci.core.BlockstorageClient(config, **kwargs)
        try:
            if is_boot:
                v = block.update_boot_volume(
                    volume_id,
                    oci.core.models.UpdateBootVolumeDetails(display_name=new_name),
                ).data
            else:
                v = block.update_volume(
                    volume_id,
                    oci.core.models.UpdateVolumeDetails(display_name=new_name),
                ).data
            return VolumeInfo(
                volume_id=str(v.id),
                display_name=str(v.display_name),
                size_gb=int(v.size_in_gbs or 0),
                lifecycle_state=str(v.lifecycle_state),
                is_boot=is_boot,
            )
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc

    async def detach_volume(self, creds: DecryptedOciCredentials, attachment_id: str) -> None:
        """Detach a block volume attachment from an instance."""
        async with self._semaphore:
            await asyncio.to_thread(self._detach_volume_sync, creds, attachment_id)

    def _detach_volume_sync(self, creds: DecryptedOciCredentials, attachment_id: str) -> None:
        import oci

        config, kwargs = self._build_client_kwargs(creds)
        compute = oci.core.ComputeClient(config, **kwargs)
        try:
            compute.detach_volume(attachment_id)
        except oci.exceptions.ServiceError as exc:
            raise self._translate_service_error(exc) from exc
