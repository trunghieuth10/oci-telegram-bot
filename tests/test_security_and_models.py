"""Core security, config redaction, URL validation, and backup filter tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from oci_bot.application.backup_service import _is_bot_backup_key
from oci_bot.config import Settings
from oci_bot.domain.models import UserRole, UserTier, validate_public_http_url
from oci_bot.infrastructure.crypto.vault import AesGcmVault
from oci_bot.infrastructure.db.repository import SqliteRepository


def test_settings_repr_redacts_secrets() -> None:
    cfg = Settings(
        bot_token="12345:SECRET_TOKEN",  # noqa: S106
        vault_master_key=b"0" * 32,
        webhook_secret="wh_secret_123",  # noqa: S106
    )
    rendered = repr(cfg)
    assert "SECRET_TOKEN" not in rendered
    assert "wh_secret_123" not in rendered


def test_validate_public_http_url_blocks_private_and_unresolvable() -> None:
    with pytest.raises(ValueError):
        validate_public_http_url("http://127.0.0.1:8080/hook")
    with pytest.raises(ValueError):
        validate_public_http_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(ValueError):
        validate_public_http_url("https://nonexistent.invalid.teleoci.test/hook")


def test_vault_encrypt_decrypt_aad_isolation() -> None:
    vault = AesGcmVault(b"A" * 32)
    ct, nonce = vault.encrypt("super-secret-pem", telegram_user_id=111)
    assert vault.decrypt(ct, nonce, telegram_user_id=111) == "super-secret-pem"
    with pytest.raises(InvalidTag):
        vault.decrypt(ct, nonce, telegram_user_id=222)


def test_backup_key_filter_only_matches_bot_archives() -> None:
    assert _is_bot_backup_key("teleoci/teleoci-20261208-120000-abcdef12.tar.gz") is True
    assert _is_bot_backup_key("teleoci/photo1.jpg") is False
    assert _is_bot_backup_key("contract.pdf") is False


def test_console_runner_blocks_cli_rc_file_and_isolates_env() -> None:
    src = Path("src/oci_bot/infrastructure/oci/console_runner.py").read_text(encoding="utf-8")
    assert "--cli-rc-file" in src
    assert "--endpoint" in src
    assert "env=safe_env" in src


def test_dockerfile_runs_as_non_root_appuser() -> None:
    df = Path("Dockerfile").read_text(encoding="utf-8")
    assert "\nUSER appuser\n" in df


def test_repository_delete_user_cleans_all_tables() -> None:
    async def _run() -> None:
        repo = SqliteRepository(":memory:")
        await repo.initialize()
        await repo.upsert_user(999, "tester", UserTier.FREE, UserRole.USER)
        assert await repo.delete_user(999) is True
        assert await repo.get_user(999) is None
        await repo.close()

    asyncio.run(_run())
