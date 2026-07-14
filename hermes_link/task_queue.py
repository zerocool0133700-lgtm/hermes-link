"""Bounded, capacity-limited execution for direct-mode tasks.

Prevents one paired peer from exhausting a node by dispatching unbounded
concurrent work. Callers reserve a queue slot (raising QueueFull/QueueClosed
if none is available -- map these to HTTP 429/503) and then dispatch the
actual work once any bookkeeping (e.g. writing the task row) is done.

Reservation is a two-phase handshake:

  1. ``reserve(peer_id)`` atomically checks and admits a slot against the
     global queue-depth bound, returning an opaque ticket.
  2. ``dispatch(ticket, fn)`` attaches the work to the ticket; it runs as
     soon as both the global and per-peer concurrency limits allow.

Splitting these lets a caller create durable state (e.g. a task row) only
after capacity is confirmed, without holding that capacity open while doing
the bookkeeping.
"""

from __future__ import annotations

from dataclasses import dataclass
import threading
import time
from typing import Callable


class QueueFull(Exception):
    """No queue slot is available (queue depth exhausted)."""


class QueueClosed(Exception):
    """The queue is shutting down and no longer accepts new work."""


@dataclass(slots=True)
class _Reservation:
    peer_id: str
    fn: Callable[[], None] | None = None
    started: bool = False


class TaskQueue:
    def __init__(self, *, max_concurrency: int, max_per_peer_concurrency: int, max_queue_depth: int):
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1")
        if max_per_peer_concurrency < 1:
            raise ValueError("max_per_peer_concurrency must be at least 1")
        if max_queue_depth < 1:
            raise ValueError("max_queue_depth must be at least 1")
        self.max_concurrency = max_concurrency
        self.max_per_peer_concurrency = max_per_peer_concurrency
        self.max_queue_depth = max_queue_depth
        self._lock = threading.Lock()
        self._running_total = 0
        self._running_by_peer: dict[str, int] = {}
        self._reservations: dict[int, _Reservation] = {}
        self._next_ticket = 0
        self._closed = False

    def reserve(self, peer_id: str) -> int:
        """Admit a queue slot for `peer_id`; raises QueueFull/QueueClosed if none is available."""
        with self._lock:
            if self._closed:
                raise QueueClosed("task queue is shutting down")
            in_flight = self._running_total + len(self._reservations)
            if in_flight >= self.max_queue_depth:
                raise QueueFull("task queue is full")
            self._next_ticket += 1
            ticket_id = self._next_ticket
            self._reservations[ticket_id] = _Reservation(peer_id=peer_id)
        return ticket_id

    def position(self, ticket_id: int) -> int | None:
        """1-based position of a reserved-but-not-yet-started ticket, or None."""
        with self._lock:
            if ticket_id not in self._reservations:
                return None
            waiting = [tid for tid, r in self._reservations.items() if not r.started]
            waiting.sort()
            return waiting.index(ticket_id) + 1 if ticket_id in waiting else None

    def dispatch(self, ticket_id: int, fn: Callable[[], None]) -> None:
        """Attach work to a reservation; it runs once capacity allows.

        A no-op if the ticket was dropped by a shutdown in the meantime.
        """
        with self._lock:
            reservation = self._reservations.get(ticket_id)
            if reservation is None:
                return
            reservation.fn = fn
        self._maybe_start()

    def cancel_reservation(self, ticket_id: int) -> None:
        with self._lock:
            self._reservations.pop(ticket_id, None)

    def _maybe_start(self) -> None:
        started: list[_Reservation] = []
        with self._lock:
            if self._closed:
                return
            for ticket_id, reservation in list(self._reservations.items()):
                if reservation.fn is None or reservation.started:
                    continue
                if self._running_total >= self.max_concurrency:
                    break
                peer_running = self._running_by_peer.get(reservation.peer_id, 0)
                if peer_running >= self.max_per_peer_concurrency:
                    continue
                reservation.started = True
                self._running_total += 1
                self._running_by_peer[reservation.peer_id] = peer_running + 1
                del self._reservations[ticket_id]
                started.append(reservation)
        for reservation in started:
            threading.Thread(target=self._run, args=(reservation,), daemon=True).start()

    def _run(self, reservation: _Reservation) -> None:
        try:
            assert reservation.fn is not None
            reservation.fn()
        finally:
            with self._lock:
                self._running_total -= 1
                remaining = self._running_by_peer.get(reservation.peer_id, 0) - 1
                if remaining <= 0:
                    self._running_by_peer.pop(reservation.peer_id, None)
                else:
                    self._running_by_peer[reservation.peer_id] = remaining
            self._maybe_start()

    def shutdown(self, wait: bool = True, timeout: float | None = None) -> None:
        """Stop accepting new work; optionally wait for running work to finish.

        Reservations that were never dispatched are dropped immediately.
        Already-running work is left to finish (or is bounded by `timeout`).
        """
        with self._lock:
            self._closed = True
            self._reservations.clear()
        if not wait:
            return
        deadline = time.monotonic() + timeout if timeout is not None else None
        while True:
            with self._lock:
                if self._running_total == 0:
                    return
            if deadline is not None and time.monotonic() > deadline:
                return
            time.sleep(0.01)
