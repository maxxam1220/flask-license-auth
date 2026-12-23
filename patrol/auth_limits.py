"""Rolling failure counts for sign-in and current-password verification.

Callers supply naive UTC and own the database transaction. Only a failed
credential check calls record_failure. A throttle response never adds time.
"""
from collections import Counter, deque
from datetime import timedelta
from hashlib import sha256
from math import ceil
from threading import Lock
from time import monotonic

from sqlalchemy import delete, select

from models import LoginAttempt, db


WINDOW = timedelta(minutes=15)


def _key(value):
    return sha256(value.encode("utf-8")).hexdigest()


def login_limits(username, remote_addr):
    username = username.strip().lower()
    source = remote_addr or "unknown"
    return (
        # Keep counting failures recorded by the previous release.
        (_key(f"{username}|{source}"), 15),
        (_key(f"login-account:{username}"), 30),
        # Allow for many employees sharing the same factory connection.
        (_key(f"login-source:{source}"), 150),
    )


def password_limits(user_id):
    return ((_key(f"current-password:{user_id}"), 10),)


def retry_after(limits, now):
    """Seconds until every applicable counter is below its threshold."""
    thresholds = dict(limits)
    failures = db.session.execute(
        select(LoginAttempt.key, LoginAttempt.created_at)
        .where(LoginAttempt.key.in_(thresholds.keys()), LoginAttempt.created_at > now - WINDOW)
        .order_by(LoginAttempt.created_at.desc())
    )
    counts = Counter()
    for key, stamp in failures:
        counts[key] += 1
        # Newest first: the first threshold reached is the last to expire.
        # This also covers extra failures from overlapping requests.
        if counts[key] == thresholds[key]:
            return ceil((stamp + WINDOW - now).total_seconds())
    return 0


def record_failure(limits, now):
    db.session.execute(delete(LoginAttempt).where(LoginAttempt.created_at <= now - WINDOW))
    db.session.add_all(LoginAttempt(key=key, created_at=now) for key, _ in limits)


class ScanWindow:
    """Per-process burst guard for signed-in accounts. No label data is retained."""
    def __init__(self, limit=30, seconds=60, clock=monotonic):
        self.limit, self.seconds, self.clock = limit, seconds, clock
        self._requests = {}
        self._lock = Lock()
        self._sweep = 0

    def admit(self, account_id):
        with self._lock:
            now = self.clock()
            cutoff = now - self.seconds
            if now >= self._sweep:
                self._requests = {key: times for key, times in self._requests.items() if times[-1] > cutoff}
                self._sweep = now + self.seconds
            times = self._requests.setdefault(account_id, deque())
            while times and times[0] <= cutoff:
                times.popleft()
            if len(times) >= self.limit:
                return max(1, ceil(times[0] - cutoff))
            times.append(now)
            return 0
