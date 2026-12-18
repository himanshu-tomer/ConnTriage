import threading
import time
from collections import deque


class RateLimiter:
    """Thread-safe sliding-window limiter shared by all visitors."""

    def __init__(self, max_calls, period_seconds):
        self.max_calls = max_calls
        self.period = period_seconds
        self.calls = deque()
        self.lock = threading.Lock()

    def allow(self):
        """Return True and record the call if the limit is not exceeded."""
        now = time.time()
        with self.lock:
            while self.calls and now - self.calls[0] > self.period:
                self.calls.popleft()
            if len(self.calls) < self.max_calls:
                self.calls.append(now)
                return True
            return False