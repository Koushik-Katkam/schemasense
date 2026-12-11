"""Backward-compatible re-export of Sequenced SSE Engine for API consumers."""

from __future__ import annotations

from schemasense.events import (
    CursorExpiredError,
    EventStore,
    SSEEvent,
    get_event_store,
)

__all__ = ["CursorExpiredError", "EventStore", "SSEEvent", "get_event_store"]
