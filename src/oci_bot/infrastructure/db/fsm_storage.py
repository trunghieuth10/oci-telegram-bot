"""SQLite-backed FSM storage for aiogram so wizard states survive bot restarts."""

from __future__ import annotations

from typing import Any, Dict, Optional

from aiogram.fsm.state import State
from aiogram.fsm.storage.base import BaseStorage, StateType, StorageKey

from oci_bot.infrastructure.db.repository import SqliteRepository


class SqliteFsmStorage(BaseStorage):
    """Persist aiogram FSM states and context data in SQLite."""

    def __init__(self, repo: SqliteRepository) -> None:
        self._repo = repo

    @staticmethod
    def _normalize_state(state: StateType) -> Optional[str]:
        if state is None:
            return None
        if isinstance(state, State):
            return state.state
        return str(state)

    async def set_state(self, key: StorageKey, state: StateType = None) -> None:
        await self._repo.set_fsm_state(
            key.bot_id,
            key.chat_id,
            key.user_id,
            key.destiny,
            self._normalize_state(state),
        )

    async def get_state(self, key: StorageKey) -> Optional[str]:
        state_val, _ = await self._repo.get_fsm_record(
            key.bot_id, key.chat_id, key.user_id, key.destiny
        )
        return state_val

    async def set_data(self, key: StorageKey, data: Dict[str, Any]) -> None:
        await self._repo.set_fsm_data(
            key.bot_id,
            key.chat_id,
            key.user_id,
            key.destiny,
            dict(data or {}),
        )

    async def get_data(self, key: StorageKey) -> Dict[str, Any]:
        _, data = await self._repo.get_fsm_record(
            key.bot_id, key.chat_id, key.user_id, key.destiny
        )
        return data

    async def close(self) -> None:
        """Repository lifecycle is managed by application shutdown."""
        return None
