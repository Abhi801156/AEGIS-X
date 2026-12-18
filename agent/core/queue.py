from queue import Queue
from typing import Optional

from agent.events.event_model import SecurityEvent


class EventQueue:
    """
    Central queue used by AEGIS-X collectors
    to send events to the processing pipeline.
    """

    def __init__(self, max_size: int = 10000):
        self._queue: Queue[SecurityEvent] = Queue(maxsize=max_size)

    def put(self, event: SecurityEvent) -> None:
        """Add an event to the queue."""
        self._queue.put(event)

    def get(self, timeout: Optional[float] = None) -> SecurityEvent:
        """Get the next event from the queue."""
        return self._queue.get(timeout=timeout)

    def task_done(self) -> None:
        """Mark the current event as processed."""
        self._queue.task_done()

    def empty(self) -> bool:
        """Check whether the queue is empty."""
        return self._queue.empty()

    def size(self) -> int:
        """Return the number of waiting events."""
        return self._queue.qsize()