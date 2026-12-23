"""Isolated clock and in-memory SQLite tests for the shared failure counters."""
from datetime import datetime, timedelta
from hashlib import sha256
import re

from flask import Flask
import pytest

from auth_limits import login_limits, password_limits, record_failure, retry_after
from models import LoginAttempt, db


NOW = datetime(2026, 12, 23, 6, 0, 0)
SOURCE = "192.0.2.1"


@pytest.fixture(autouse=True)
def memory_database():
    app = Flask(__name__)
    app.config.update(TESTING=True, SQLALCHEMY_DATABASE_URI="sqlite://")
    db.init_app(app)
    with app.app_context():
        LoginAttempt.__table__.create(db.engine)
        try:
            yield
        finally:
            db.session.remove()
            db.engine.dispose()


def fail(limits, count, when=NOW):
    for _ in range(count):
        record_failure(limits, when)


@pytest.mark.parametrize("address", [SOURCE, None])
def test_existing_pair_keys_and_exact_expiration(address):
    old_key = sha256(("staff|" + (address or "unknown")).encode()).hexdigest()
    db.session.add_all(LoginAttempt(key=old_key, created_at=NOW) for _ in range(14))
    limits = login_limits(" Staff ", address)
    assert retry_after(limits, NOW) == 0
    record_failure(limits, NOW)
    assert retry_after(limits, NOW) == 900
    assert retry_after(limits, NOW + timedelta(seconds=899, microseconds=999999)) == 1
    assert retry_after(limits, NOW + timedelta(seconds=900)) == 0
    assert retry_after(login_limits("other", address), NOW) == 0


def test_account_limit_across_sources_but_longest_wait_for_pair():
    first = login_limits("staff", SOURCE)
    second = login_limits("staff", "192.0.2.2")
    third = login_limits("staff", "192.0.2.3")
    fail(first, 15, NOW - timedelta(minutes=14))
    fail(second, 14, NOW - timedelta(minutes=5))
    assert retry_after(third, NOW) == 0
    record_failure(second, NOW)
    assert retry_after(third, NOW) == 60
    assert retry_after(second, NOW) == 600
    assert retry_after(third, NOW + timedelta(seconds=60)) == 0
    assert retry_after(second, NOW + timedelta(seconds=60)) == 540


def test_shared_network_has_its_own_higher_limit():
    for number in range(10):
        fail(login_limits(f"employee{number}", SOURCE), 14)
    fail(login_limits("extra", SOURCE), 9)
    new_user = login_limits("other", SOURCE)
    assert retry_after(new_user, NOW) == 0
    record_failure(login_limits("extra", SOURCE), NOW)
    assert retry_after(new_user, NOW) == 900
    assert retry_after(login_limits("other", "192.0.2.42"), NOW) == 0


def test_current_password_is_independent_and_handles_overlapping_failures():
    limits = password_limits(42)
    fail(limits, 1, NOW - timedelta(minutes=10))
    fail(limits, 8)
    assert retry_after(limits, NOW) == 0
    record_failure(limits, NOW)
    assert retry_after(limits, NOW) == 300
    record_failure(limits, NOW)
    assert retry_after(limits, NOW) == 900
    assert retry_after(password_limits(43), NOW) == 0
    assert retry_after(login_limits("42", SOURCE), NOW) == 0


def test_failures_and_expired_cleanup_share_the_callers_transaction():
    login = login_limits("staff", SOURCE)
    record_failure(login, NOW - timedelta(minutes=15))
    db.session.commit()
    existing = set(db.session.scalars(db.select(LoginAttempt.key)))
    assert len(existing) == 3 and all(re.fullmatch("[a-f0-9]{64}", key) for key in existing)
    password = password_limits(42)
    record_failure(password, NOW)
    key = db.session.scalars(db.select(LoginAttempt.key)).one()
    assert re.fullmatch("[a-f0-9]{64}", key) and key not in existing
    db.session.rollback()
    assert set(db.session.scalars(db.select(LoginAttempt.key))) == existing
