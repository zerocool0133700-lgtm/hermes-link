import threading
import time

import pytest

from hermes_link.task_queue import QueueClosed, QueueFull, TaskQueue


def run_and_release(queue, peer, barrier, release, started):
    ticket = queue.reserve(peer)

    def work():
        started.append(peer)
        barrier.wait(timeout=5)
        release.wait(timeout=5)

    queue.dispatch(ticket, work)


def test_reserve_and_dispatch_runs_the_function():
    queue = TaskQueue(max_concurrency=2, max_per_peer_concurrency=2, max_queue_depth=4)
    done = threading.Event()
    result = {}

    ticket = queue.reserve("peer-a")
    queue.dispatch(ticket, lambda: (result.setdefault("ran", True), done.set()))

    assert done.wait(timeout=2)
    assert result["ran"] is True


def test_global_concurrency_limit_blocks_extra_reservations_from_running_concurrently():
    queue = TaskQueue(max_concurrency=1, max_per_peer_concurrency=5, max_queue_depth=5)
    release = threading.Event()
    started = []
    started_lock = threading.Lock()

    def slow_work(name):
        with started_lock:
            started.append(name)
        release.wait(timeout=5)

    ticket_a = queue.reserve("peer-a")
    queue.dispatch(ticket_a, lambda: slow_work("a"))

    # Give the first task a moment to actually start before reserving the second.
    deadline = time.monotonic() + 2
    while not started and time.monotonic() < deadline:
        time.sleep(0.01)
    assert started == ["a"]

    ticket_b = queue.reserve("peer-b")
    queue.dispatch(ticket_b, lambda: slow_work("b"))

    time.sleep(0.2)
    with started_lock:
        assert started == ["a"]  # b is queued behind the global concurrency limit

    release.set()
    deadline = time.monotonic() + 2
    while len(started) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert set(started) == {"a", "b"}
    queue.shutdown()


def test_per_peer_concurrency_limit_is_independent_of_other_peers():
    queue = TaskQueue(max_concurrency=5, max_per_peer_concurrency=1, max_queue_depth=5)
    release_a = threading.Event()
    started = []
    started_lock = threading.Lock()

    def slow_work(name, release):
        with started_lock:
            started.append(name)
        release.wait(timeout=5)

    ticket_a1 = queue.reserve("peer-a")
    queue.dispatch(ticket_a1, lambda: slow_work("a1", release_a))

    deadline = time.monotonic() + 2
    while not started and time.monotonic() < deadline:
        time.sleep(0.01)

    # Second task for the SAME peer must wait even though global concurrency allows it.
    done_a2 = threading.Event()
    ticket_a2 = queue.reserve("peer-a")
    queue.dispatch(ticket_a2, lambda: (started.append("a2"), done_a2.set()))

    # A task for a DIFFERENT peer should run immediately.
    done_b = threading.Event()
    ticket_b = queue.reserve("peer-b")
    queue.dispatch(ticket_b, lambda: (started.append("b"), done_b.set()))

    assert done_b.wait(timeout=2)
    assert not done_a2.is_set()

    release_a.set()
    assert done_a2.wait(timeout=2)
    queue.shutdown()


def test_reserve_raises_queue_full_when_queue_depth_exhausted():
    queue = TaskQueue(max_concurrency=1, max_per_peer_concurrency=1, max_queue_depth=1)
    release = threading.Event()
    ticket = queue.reserve("peer-a")
    queue.dispatch(ticket, lambda: release.wait(timeout=5))

    with pytest.raises(QueueFull):
        queue.reserve("peer-b")

    release.set()
    queue.shutdown()


def test_reserve_raises_queue_closed_after_shutdown():
    queue = TaskQueue(max_concurrency=1, max_per_peer_concurrency=1, max_queue_depth=1)
    queue.shutdown()
    with pytest.raises(QueueClosed):
        queue.reserve("peer-a")


def test_shutdown_waits_for_running_work_to_finish():
    queue = TaskQueue(max_concurrency=1, max_per_peer_concurrency=1, max_queue_depth=1)
    finished = threading.Event()

    def slow_work():
        time.sleep(0.3)
        finished.set()

    ticket = queue.reserve("peer-a")
    queue.dispatch(ticket, slow_work)

    queue.shutdown(wait=True, timeout=5)
    assert finished.is_set()


def test_shutdown_drops_reservations_that_were_never_dispatched():
    queue = TaskQueue(max_concurrency=1, max_per_peer_concurrency=1, max_queue_depth=2)
    ticket = queue.reserve("peer-a")  # never dispatched
    queue.shutdown()
    # dispatch after shutdown should be a no-op, not raise, and not run the fn
    ran = []
    queue.dispatch(ticket, lambda: ran.append(True))
    time.sleep(0.1)
    assert ran == []
