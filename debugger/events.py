"""Thread-safe browser event broker."""

from __future__ import annotations

import queue
import threading


class EventBroker:
    """Fan out debugger events to all connected browser clients."""

    def __init__(self) -> None:
        """Create an empty subscriber set."""
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue] = set()

    def subscribe(self) -> queue.Queue:
        """Register and return a queue for one browser connection."""
        subscriber: queue.Queue = queue.Queue(maxsize=500)
        with self._lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: queue.Queue) -> None:
        """Remove a browser queue that disconnected."""
        with self._lock:
            self._subscribers.discard(subscriber)

    def publish(self, event: dict) -> None:
        """Publish one event without allowing slow clients to block debugging."""
        with self._lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(event)
            except queue.Full:
                try:
                    subscriber.get_nowait()
                    subscriber.put_nowait(event)
                except (queue.Empty, queue.Full):
                    pass
