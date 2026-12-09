"""Container-safe entrypoint ensuring DB directory exists and dropping root privileges."""

from __future__ import annotations

import os
from pathlib import Path

from oci_bot.config import Settings

APP_UID = 10001
APP_GID = 10001


def prepare_database_dir(db_path: str) -> None:
    """Create database parent directory and fix ownership when running as root."""
    if not db_path or db_path == ":memory:":
        return
    db_dir = Path(db_path).expanduser().resolve().parent
    db_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            os.chown(db_dir, APP_UID, APP_GID)
            for item in db_dir.iterdir():
                if item.is_symlink():
                    continue
                try:
                    os.chown(item, APP_UID, APP_GID)
                except OSError:
                    pass
        except OSError:
            pass


def drop_privileges_if_root() -> None:
    """Drop root privileges to appuser (10001:10001) when started as root in Docker."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    os.environ["HOME"] = "/home/appuser"
    if hasattr(os, 'setgroups'):
        os.setgroups([])
    os.setgid(APP_GID)
    os.setuid(APP_UID)


def run() -> None:
    """Prepare environment/DB directory, drop root if needed, and start bot."""
    Settings._load_dotenv_if_present()
    db_path = os.environ.get("DATABASE_PATH", "").strip() or "data/oci_bot.db"
    prepare_database_dir(db_path)
    drop_privileges_if_root()
    from oci_bot.main import main

    main()


if __name__ == "__main__":
    run()
