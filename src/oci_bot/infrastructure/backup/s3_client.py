"""Pure-stdlib AWS Signature V4 client compatible with AWS S3 and Cloudflare R2."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import httpx


@dataclass(frozen=True, slots=True)
class S3ObjectInfo:
    """Metadata for a stored backup object in S3 or Cloudflare R2."""

    key: str
    last_modified: datetime
    size: int


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _get_signature_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    return _sign(k_service, "aws4_request")


def parse_s3_endpoint(raw_url: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Normalize an S3/R2 endpoint URL and auto-extract bucket name & region if present."""
    cleaned = raw_url.strip()
    if cleaned and not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme or "https"
    host = parsed.netloc
    path = parsed.path.strip("/")

    bucket: Optional[str] = None
    region: Optional[str] = None

    if path:
        bucket = path.split("/")[0]
    else:
        aws_reg = re.match(r"^(.+?)\.s3\.([a-z0-9-]+)\.amazonaws\.com$", host)
        aws_std = re.match(r"^(.+?)\.s3\.amazonaws\.com$", host)
        if aws_reg:
            bucket, region = aws_reg.group(1), aws_reg.group(2)
            host = f"s3.{region}.amazonaws.com"
        elif aws_std:
            bucket, region = aws_std.group(1), "us-east-1"
            host = "s3.amazonaws.com"

    if region is None:
        if host.endswith(".r2.cloudflarestorage.com"):
            region = "auto"
        else:
            m_reg = re.match(r"^s3\.([a-z0-9-]+)\.amazonaws\.com$", host)
            if m_reg:
                region = m_reg.group(1)

    return f"{scheme}://{host}", bucket, region


def _extract_r2_account_id(endpoint_url: str) -> str:
    host = urllib.parse.urlparse(endpoint_url).netloc
    m = re.match(r"^([a-fA-F0-9]+)\.r2\.cloudflarestorage\.com$", host)
    if not m:
        raise ValueError(
            "Cloudflare R2 Bearer Token requires an R2 endpoint "
            "(https://<account_id>.r2.cloudflarestorage.com)."
        )
    return m.group(1)


class S3SigV4Client:
    """Minimal, zero-dependency AWS SigV4 REST client for S3/R2 backups."""

    @staticmethod
    def build_signed_headers(
        *,
        method: str,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        object_key: str = "",
        query_params: Optional[Dict[str, str]] = None,
        payload: bytes = b"",
        now: Optional[datetime] = None,
    ) -> Tuple[str, Dict[str, str]]:
        """Construct the path-style URL and AWS4-HMAC-SHA256 signed headers."""
        parsed = urllib.parse.urlparse(endpoint_url.rstrip("/"))
        if parsed.scheme not in ("https", "http"):
            raise ValueError("S3/R2 endpoint_url must start with https:// or http://")

        host = parsed.netloc
        clean_key = object_key.lstrip("/")
        canonical_uri = (
            f"/{bucket}/{urllib.parse.quote(clean_key, safe='/')}"
            if clean_key
            else f"/{bucket}"
        )
        base_url = f"{parsed.scheme}://{host}{canonical_uri}"

        sorted_qs = sorted((query_params or {}).items())
        canonical_querystring = urllib.parse.urlencode(sorted_qs, quote_via=urllib.parse.quote)
        full_url = f"{base_url}?{canonical_querystring}" if canonical_querystring else base_url

        dt = now or datetime.now(timezone.utc)
        amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = dt.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(payload).hexdigest()

        canonical_headers = (
            f"host:{host}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = (
            f"{method}\n{canonical_uri}\n{canonical_querystring}\n"
            f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
        )

        scope = f"{date_stamp}/{region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )
        signing_key = _get_signature_key(secret_access_key, date_stamp, region, "s3")
        signature = hmac.new(
            signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()

        headers = {
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }
        return full_url, headers

    async def put_object(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        key: str,
        data: bytes,
    ) -> None:
        """Upload bytes to an S3/R2 bucket."""
        if access_key_id == "__BEARER__":
            acct = _extract_r2_account_id(endpoint_url)
            enc_key = urllib.parse.quote(key.lstrip("/"), safe="/")
            url = (
                f"https://api.cloudflare.com/client/v4/accounts/{acct}"
                f"/r2/buckets/{bucket}/objects/{enc_key}"
            )
            headers = {
                "Authorization": f"Bearer {secret_access_key}",
                "Content-Type": "application/gzip",
            }
            await self._request_async("PUT", url, headers, data)
            return

        url, headers = self.build_signed_headers(
            method="PUT",
            endpoint_url=endpoint_url,
            bucket=bucket,
            region=region,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            object_key=key,
            payload=data,
        )
        headers["Content-Type"] = "application/gzip"
        await self._request_async("PUT", url, headers, data)

    async def get_object(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        key: str,
    ) -> bytes:
        """Download an object's raw bytes from an S3/R2 bucket."""
        if access_key_id == "__BEARER__":
            acct = _extract_r2_account_id(endpoint_url)
            enc_key = urllib.parse.quote(key.lstrip("/"), safe="/")
            url = (
                f"https://api.cloudflare.com/client/v4/accounts/{acct}"
                f"/r2/buckets/{bucket}/objects/{enc_key}"
            )
            headers = {"Authorization": f"Bearer {secret_access_key}"}
            return await self._request_async("GET", url, headers, None)

        url, headers = self.build_signed_headers(
            method="GET",
            endpoint_url=endpoint_url,
            bucket=bucket,
            region=region,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            object_key=key,
        )
        return await self._request_async("GET", url, headers, None)

    async def list_objects(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        prefix: str,
    ) -> List[S3ObjectInfo]:
        """List objects under a prefix using S3 ListObjectsV2 or R2 API Token."""
        if access_key_id == "__BEARER__":
            acct = _extract_r2_account_id(endpoint_url)
            base_url = (
                f"https://api.cloudflare.com/client/v4/accounts/{acct}"
                f"/r2/buckets/{bucket}/objects"
            )
            headers = {"Authorization": f"Bearer {secret_access_key}"}
            results: List[S3ObjectInfo] = []
            cursor: Optional[str] = None
            for _ in range(10):
                params: Dict[str, str] = {}
                if prefix:
                    params["prefix"] = prefix
                if cursor:
                    params["cursor"] = cursor
                qs = urllib.parse.urlencode(params)
                url = f"{base_url}?{qs}" if qs else base_url
                body = await self._request_async("GET", url, headers, None)
                payload = json.loads(body.decode("utf-8"))
                items = payload.get("result") or []
                if isinstance(items, dict):
                    items = items.get("objects") or []
                for item in items:
                    dt_str = str(item.get("last_modified") or "").replace("Z", "+00:00")
                    lm = (
                        datetime.fromisoformat(dt_str)
                        if dt_str
                        else datetime.now(timezone.utc)
                    )
                    results.append(
                        S3ObjectInfo(
                            key=str(item.get("key", "")),
                            last_modified=lm,
                            size=int(item.get("size", 0)),
                        )
                    )
                info = payload.get("result_info") or {}
                cursor = info.get("cursor") if info.get("is_truncated") else None
                if not cursor:
                    break
            return results

        all_results: List[S3ObjectInfo] = []
        token: Optional[str] = None
        for _ in range(10):
            qparams: Dict[str, str] = {"list-type": "2", "prefix": prefix}
            if token:
                qparams["continuation-token"] = token
            url, headers = self.build_signed_headers(
                method="GET",
                endpoint_url=endpoint_url,
                bucket=bucket,
                region=region,
                access_key_id=access_key_id,
                secret_access_key=secret_access_key,
                query_params=qparams,
            )
            body = await self._request_async("GET", url, headers, None)
            all_results.extend(self._parse_list_xml(body))
            text = body.decode("utf-8", errors="ignore")
            trunc_m = re.search(r"<IsTruncated>(.*?)</IsTruncated>", text)
            tok_m = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", text)
            if trunc_m and trunc_m.group(1).strip().lower() == "true" and tok_m:
                token = tok_m.group(1).strip()
            else:
                break
        return all_results

    async def delete_object(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        key: str,
    ) -> None:
        """Delete an object from an S3/R2 bucket."""
        if access_key_id == "__BEARER__":
            acct = _extract_r2_account_id(endpoint_url)
            enc_key = urllib.parse.quote(key.lstrip("/"), safe="/")
            url = (
                f"https://api.cloudflare.com/client/v4/accounts/{acct}"
                f"/r2/buckets/{bucket}/objects/{enc_key}"
            )
            headers = {"Authorization": f"Bearer {secret_access_key}"}
            await self._request_async("DELETE", url, headers, None)
            return

        url, headers = self.build_signed_headers(
            method="DELETE",
            endpoint_url=endpoint_url,
            bucket=bucket,
            region=region,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            object_key=key,
        )
        await self._request_async("DELETE", url, headers, None)

    @staticmethod
    async def _request_async(
        method: str, url: str, headers: Dict[str, str], data: Optional[bytes]
    ) -> bytes:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.request(method=method, url=url, headers=headers, content=data)
            resp.raise_for_status()
            return resp.content

    @staticmethod
    def _parse_list_xml(xml_bytes: bytes) -> List[S3ObjectInfo]:
        text = xml_bytes.decode("utf-8", errors="ignore")
        results: List[S3ObjectInfo] = []
        for block in re.findall(r"<Contents>(.*?)</Contents>", text, re.DOTALL):
            key_m = re.search(r"<Key>(.*?)</Key>", block)
            mod_m = re.search(r"<LastModified>(.*?)</LastModified>", block)
            size_m = re.search(r"<Size>(\d+)</Size>", block)
            if key_m is None or mod_m is None:
                continue
            dt_str = mod_m.group(1).strip().replace("Z", "+00:00")
            results.append(
                S3ObjectInfo(
                    key=key_m.group(1).strip(),
                    last_modified=datetime.fromisoformat(dt_str),
                    size=int(size_m.group(1)) if size_m else 0,
                )
            )
        return results
