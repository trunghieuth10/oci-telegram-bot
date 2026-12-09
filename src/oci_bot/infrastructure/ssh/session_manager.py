"""In-memory ephemeral SSH key generator and auto-wiping SSH session manager."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def generate_ephemeral_ed25519_keypair() -> Tuple[str, str]:
    """Generate an in-memory Ed25519 keypair returning (private_pem, openssh_public_key)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_openssh = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        .decode("utf-8")
    )
    return private_pem, f"{public_openssh} teleoci-ephemeral"


def generate_rsa_4096_keypair() -> Tuple[str, str]:
    """Generate an in-memory RSA-4096 keypair returning (private_pem, openssh_public_key)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_openssh = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        .decode("utf-8")
    )
    return private_pem, f"{public_openssh} teleoci-rsa4096"


def derive_public_key_from_pem(private_pem: str) -> str:
    """Derive the OpenSSH public key string from a PEM private key."""
    private_key = serialization.load_pem_private_key(
        private_pem.encode("utf-8"), password=None
    )
    public_openssh = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        .decode("utf-8")
    )
    return f"{public_openssh} teleoci-vault"


def compute_ssh_fingerprint(public_key: str) -> str:
    """Compute OpenSSH-style SHA256 fingerprint for a public key."""
    parts = public_key.strip().split()
    if len(parts) < 2:
        return "unknown"
    try:
        raw = base64.b64decode(parts[1].encode("ascii"))
        digest = hashlib.sha256(raw).digest()
        b64 = base64.b64encode(digest).decode("ascii").rstrip("=")
        return f"SHA256:{b64}"
    except Exception:
        return "unknown"


@dataclass(slots=True)
class SshSession:
    """Ephemeral in-memory SSH session bound to a single Telegram user."""

    telegram_user_id: int
    host: str
    username: str
    port: int = 22
    private_key_pem: Optional[str] = None
    password: Optional[str] = None
    last_active: float = field(default_factory=time.monotonic)


class SshSessionManager:
    """Manages short-lived SSH command execution in RAM with automatic credential wiping."""

    def __init__(
        self,
        idle_timeout_seconds: float = 900.0,
        command_timeout_seconds: float = 900.0,
        repo: Any = None,
    ) -> None:
        self._idle_timeout = idle_timeout_seconds
        self._command_timeout = command_timeout_seconds
        self._repo = repo
        self._sessions: Dict[int, SshSession] = {}
        self._ephemeral_keys: Dict[int, str] = {}
        self._host_ports: Dict[Tuple[int, str], int] = {}
        self._running_tasks: Dict[int, asyncio.Task[Any]] = {}


    def clear_user_data(self, telegram_user_id: int) -> None:
        """Wipe all SSH sessions, ephemeral keys, and remembered ports for a user."""
        self.close_session(telegram_user_id)
        for key in [k for k in self._host_ports if k[0] == telegram_user_id]:
            self._host_ports.pop(key, None)

    def remember_host_port(self, telegram_user_id: int, host: str, port: int) -> None:
        """Remember the last custom SSH port for a (user, host) in RAM until restart."""
        self._host_ports[(telegram_user_id, host.strip())] = port

    def get_remembered_host_port(self, telegram_user_id: int, host: str) -> Optional[int]:
        """Return the last custom SSH port remembered in RAM for this (user, host)."""
        return self._host_ports.get((telegram_user_id, host.strip()))

    def set_timeouts(self, idle_seconds: float, command_seconds: float) -> None:
        """Live-update SSH idle and command execution timeouts."""
        self._idle_timeout = max(60.0, idle_seconds)
        self._command_timeout = max(10.0, command_seconds)

    def get_timeouts(self) -> Tuple[float, float]:
        """Return (idle_timeout_seconds, command_timeout_seconds)."""
        return self._idle_timeout, self._command_timeout

    def store_ephemeral_key(self, telegram_user_id: int, private_key_pem: str) -> None:
        """Temporarily cache a generated ephemeral private key in RAM for a user."""
        self._ephemeral_keys[telegram_user_id] = private_key_pem

    def pop_ephemeral_key(self, telegram_user_id: int) -> Optional[str]:
        """Retrieve and immediately remove the cached ephemeral key from RAM."""
        return self._ephemeral_keys.pop(telegram_user_id, None)

    def get_ephemeral_key(self, telegram_user_id: int) -> Optional[str]:
        """Peek at the cached ephemeral key without removing it yet."""
        return self._ephemeral_keys.get(telegram_user_id)

    def open_session(
        self,
        telegram_user_id: int,
        *,
        host: str,
        username: str,
        port: int = 22,
        private_key_pem: Optional[str] = None,
        password: Optional[str] = None,
    ) -> SshSession:
        """Create or replace the user's active in-memory SSH session (key or password)."""
        if not private_key_pem and not password:
            raise ValueError("Either private_key_pem or password must be provided.")
        session = SshSession(
            telegram_user_id=telegram_user_id,
            host=host.strip(),
            username=username.strip() or "ubuntu",
            port=port,
            private_key_pem=private_key_pem,
            password=password,
        )
        self._sessions[telegram_user_id] = session
        return session

    def get_session(self, telegram_user_id: int) -> Optional[SshSession]:
        """Return active session if not expired; otherwise wipe it immediately."""
        session = self._sessions.get(telegram_user_id)
        if session is None:
            return None
        if time.monotonic() - session.last_active > self._idle_timeout:
            self.close_session(telegram_user_id)
            return None
        return session

    def register_running_task(self, telegram_user_id: int, task: asyncio.Task[Any]) -> None:
        """Track a background SSH command task for cancellation."""
        prev = self._running_tasks.get(telegram_user_id)
        if prev is not None and not prev.done() and prev is not task:
            prev.cancel()
        self._running_tasks[telegram_user_id] = task

    def clear_running_task(self, telegram_user_id: int, task: asyncio.Task[Any]) -> None:
        """Remove task reference if it is still the active one."""
        if self._running_tasks.get(telegram_user_id) is task:
            self._running_tasks.pop(telegram_user_id, None)

    def cancel_running_command(self, telegram_user_id: int) -> bool:
        """Cancel an in-flight SSH command for this user without closing the session."""
        task = self._running_tasks.pop(telegram_user_id, None)
        if task is not None and not task.done():
            task.cancel()
            return True
        return False

    async def reset_known_host(self, telegram_user_id: int, host: str, port: int = 22) -> bool:
        """Reset the stored TOFU SSH host key fingerprint for this user and host."""
        if self._repo is None:
            return False
        scoped_host = f"{telegram_user_id}:{host.strip()}"
        return bool(await self._repo.delete_ssh_known_host(scoped_host, port))

    def close_session(self, telegram_user_id: int) -> bool:
        """Close the SSH session and wipe private key/password material from RAM."""
        self.cancel_running_command(telegram_user_id)
        had_session = self._sessions.pop(telegram_user_id, None) is not None
        self._ephemeral_keys.pop(telegram_user_id, None)
        return had_session

    async def run_command(
        self, telegram_user_id: int, command: str, timeout_seconds: Optional[float] = None
    ) -> Tuple[int, str]:
        """Execute a single shell command on the remote host over SSH."""
        session = self.get_session(telegram_user_id)
        if session is None:
            raise RuntimeError("SSH session expired or not active. Reconnect from /instances.")

        import asyncssh

        session.last_active = time.monotonic()
        connect_kwargs: Dict[str, Any] = {
            "port": session.port,
            "username": session.username,
            "known_hosts": None,
            "connect_timeout": 10,
        }
        if session.private_key_pem:
            connect_kwargs["client_keys"] = [asyncssh.import_private_key(session.private_key_pem)]
        elif session.password:
            connect_kwargs["password"] = session.password

        scoped_host = f"{telegram_user_id}:{session.host}"
        saved_fp: Optional[str] = None
        if self._repo is not None:
            saved_fp = await self._repo.get_ssh_known_host(scoped_host, session.port)
        seen_fp: Dict[str, str] = {}

        class _TofuClient(asyncssh.SSHClient):
            def validate_host_public_key(
                self, _host: str, _addr: str, _port: int, key: Any
            ) -> bool:
                fp = hashlib.sha256(key.encode_ssh_public()).hexdigest()
                seen_fp["fp"] = fp
                if saved_fp is not None and fp != saved_fp:
                    return False
                return True

        connect_kwargs["client_factory"] = _TofuClient
        try:
            conn_cm = asyncssh.connect(session.host, **connect_kwargs)  # noqa: S507
            conn = await conn_cm.__aenter__()
        except asyncssh.HostKeyNotVerifiable as exc:
            raise RuntimeError(
                f"SSH host key mismatch for {session.host}:{session.port}! "
                "Possible MITM attack or VM rebuild. Use /ssh_reset_host to reset."
            ) from exc

        async with conn:
            if self._repo is not None and saved_fp is None and "fp" in seen_fp:
                try:
                    await self._repo.upsert_ssh_known_host(scoped_host, session.port, seen_fp["fp"])
                except Exception as exc:
                    logging.getLogger(__name__).debug("SSH TOFU save skipped: %s", exc)
            effective_timeout = (
                timeout_seconds if timeout_seconds is not None else self._command_timeout
            )
            result = await asyncio.wait_for(
                conn.run(command, check=False), timeout=effective_timeout
            )
            combined = (result.stdout or "") + (result.stderr or "")
            output = combined.strip() or "(no output)"
            return int(result.exit_status or 0), output[:13600]
