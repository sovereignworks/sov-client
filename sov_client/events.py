"""Thread-safe ordered CloudEvents v1.0 SSE event bus with explicit resync on overflow."""

from __future__ import annotations

import copy
import json
import queue
import threading
from datetime import datetime, timezone
from uuid import uuid4

RESYNC_SENTINEL = object()
STOP_SENTINEL = object()


def format_sse(event: dict) -> bytes:
    payload = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    return f"id: {event['seq']}\nevent: {event['type']}\ndata: {payload}\n\n".encode("utf-8")


class EventBus:
    def __init__(self, max_events: int = 500, subscriber_maxsize: int = 64) -> None:
        if max_events < 1 or subscriber_maxsize < 1:
            raise ValueError("buffer sizes must be >= 1")
        self._max_events = max_events
        self._sub_maxsize = subscriber_maxsize
        self._lock = threading.Lock()
        self._seq = 0
        self._events: list[dict] = []
        self._subscribers: list[queue.Queue] = []

    def latest_seq(self) -> int:
        with self._lock:
            return self._seq

    def publish(
        self,
        event_type: str,
        data: dict,
        correlation_id: str | None = None,
        source: str = "sov-client",
    ) -> dict:
        with self._lock:
            self._seq += 1
            seq = self._seq
            stored = {
                "specversion": "1.0",
                "id": str(seq),
                "seq": seq,
                "source": source,
                "type": event_type,
                "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "correlation_id": correlation_id or str(uuid4()),
                "data": copy.deepcopy(data),
            }
            self._events.append(stored)
            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events :]
            # Deliver strictly in sequence order while holding lock; overflow triggers explicit resync.
            for sub in self._subscribers:
                ev_copy = copy.deepcopy(stored)
                try:
                    sub.put_nowait(ev_copy)
                except queue.Full:
                    while True:
                        try:
                            sub.get_nowait()
                        except queue.Empty:
                            break
                    try:
                        sub.put_nowait(RESYNC_SENTINEL)
                    except queue.Full:
                        pass
            return copy.deepcopy(stored)

    def _since_locked(self, last_seq: int) -> tuple[list[dict], bool]:
        if last_seq < 0 or last_seq > self._seq:
            return [], True
        if last_seq == self._seq:
            return [], False
        if not self._events:
            return [], True
        oldest = self._events[0]["seq"]
        gap = oldest > last_seq + 1
        return [copy.deepcopy(e) for e in self._events if e["seq"] > last_seq], gap

    def since(self, last_seq: int) -> tuple[list[dict], bool]:
        with self._lock:
            return self._since_locked(last_seq)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=self._sub_maxsize)
        with self._lock:
            self._subscribers.append(q)
        return q

    def subscribe_with_replay(
        self, last_seq: int | None
    ) -> tuple[queue.Queue, int, list[dict], bool]:
        """Atomically subscribe and capture replay/gap state so no event falls between subscribe and replay."""
        q: queue.Queue = queue.Queue(maxsize=self._sub_maxsize)
        with self._lock:
            self._subscribers.append(q)
            watermark = self._seq
            if last_seq is None:
                return q, watermark, [], True
            events, gap = self._since_locked(last_seq)
            return q, watermark, events, gap

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def notify_stop(self) -> None:
        with self._lock:
            for sub in self._subscribers:
                while True:
                    try:
                        sub.put_nowait(STOP_SENTINEL)
                        break
                    except queue.Full:
                        try:
                            sub.get_nowait()
                        except queue.Empty:
                            break
