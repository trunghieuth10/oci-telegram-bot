"""Safe, ephemeral-config OCI CLI runner for the Admin OCI Console."""

from __future__ import annotations

import asyncio
import os
import shlex
import shutil
import tempfile
from pathlib import Path
from typing import Dict, Optional, Tuple

from oci_bot.domain.models import DecryptedOciCredentials


class OciConsoleRunner:
    """Executes OCI CLI commands with an ephemeral 0600 config directory (no shell=True)."""

    def __init__(self, timeout_seconds: float = 30.0) -> None:
        self._timeout = timeout_seconds
        self._running_procs: Dict[int, asyncio.subprocess.Process] = {}
        self._running_tasks: Dict[int, asyncio.Task[None]] = {}

    def register_task(self, user_id: int, task: asyncio.Task[None]) -> None:
        prev = self._running_tasks.get(user_id)
        if prev is not None and not prev.done() and prev is not task:
            prev.cancel()
        self._running_tasks[user_id] = task

    def cancel(self, user_id: int) -> bool:
        """Cancel an in-flight OCI CLI command for this admin."""
        cancelled = False
        proc = self._running_procs.pop(user_id, None)
        if proc is not None and proc.returncode is None:
            proc.kill()
            cancelled = True
        task = self._running_tasks.pop(user_id, None)
        if task is not None and not task.done():
            task.cancel()
            cancelled = True
        return cancelled

    async def run(
        self,
        creds: DecryptedOciCredentials,
        raw_command: str,
        user_id: Optional[int] = None,
    ) -> Tuple[int, str]:
        """Run an OCI CLI command safely and shred the temporary config immediately."""
        oci_bin = shutil.which("oci")
        if not oci_bin:
            return 127, "OCI CLI binary ('oci') is not installed in this environment."

        tokens = shlex.split(raw_command.strip())
        if not tokens:
            return 2, "Empty command. Example: iam region list"
        if tokens[0] == "oci":
            tokens = tokens[1:]
        if not tokens:
            return 2, "Specify an OCI subcommand. Example: compute instance list"
        blocked_flags = {
            "--config-file",
            "--cli-rc-file",
            "--rc-file",
            "--auth",
            "--profile",
            "--defaults-file",
            "--endpoint",
            "--cert-bundle",
        }
        for tok in tokens:
            flag_name = tok.split("=", 1)[0].strip().lower()
            if flag_name in blocked_flags:
                return 2, f"Blocked CLI flag '{flag_name}' for security reasons."

        with tempfile.TemporaryDirectory(prefix="teleoci_cli_") as tmpdir:
            os.chmod(tmpdir, 0o700)
            key_path = Path(tmpdir) / "oci_api_key.pem"
            cfg_path = Path(tmpdir) / "config"
            key_path.write_text(creds.private_key_pem, encoding="utf-8")
            os.chmod(key_path, 0o600)
            cfg_path.write_text(
                "[DEFAULT]\n"
                f"user={creds.user_ocid}\n"
                f"fingerprint={creds.fingerprint}\n"
                f"tenancy={creds.tenancy_ocid}\n"
                f"region={creds.region}\n"
                f"key_file={key_path}\n",
                encoding="utf-8",
            )
            os.chmod(cfg_path, 0o600)

            safe_env = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "HOME": tmpdir,
                "TMPDIR": tmpdir,
                "LANG": os.environ.get("LANG", "C.UTF-8"),
                "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
                "OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING": "True",
            }
            cmd = [oci_bin, "--config-file", str(cfg_path), *tokens]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=safe_env,
            )
            if user_id is not None:
                self._running_procs[user_id] = proc
            try:
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(), timeout=self._timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return 124, f"OCI CLI command timed out after {int(self._timeout)}s."
            except asyncio.CancelledError:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
                raise
            finally:
                if user_id is not None and self._running_procs.get(user_id) is proc:
                    self._running_procs.pop(user_id, None)

            try:
                key_path.write_text("0" * len(creds.private_key_pem), encoding="utf-8")
            except OSError:
                pass
            combined = (
                stdout_b.decode("utf-8", errors="replace")
                + stderr_b.decode("utf-8", errors="replace")
            ).strip()
            return int(proc.returncode or 0), (combined or "(no output)")[:13600]
