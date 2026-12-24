"""Upgrade a populated v25 register without changing labels or historical data."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from migrations import LATEST_VERSION, upgrade_schema
from models import SchemaVersion, db
from scale_models import Scale, ScaleEvent
from test_app import FIXED_NOW, actors_only, application
from test_scales import connected, scan, submit


@pytest.fixture
def v25(application):
    # v26 changes only the contents of the register. The tables created by
    # the in-memory application fixture have the same structure as v25.
    assert db.engine.dialect.name == "sqlite"
    db.session.add(SchemaVersion(version=25))
    db.session.commit()


@pytest.fixture
def ten_scales(v25):
    original = [Scale(code=f"SC-{n:02}", name=f"磅秤 {n:02}") for n in range(1, 11)]
    db.session.add_all(original)
    db.session.commit()
    return original


def _snapshot():
    return (
        db.session.execute(select(Scale.__table__).order_by(Scale.id)).all(),
        db.session.execute(select(ScaleEvent.__table__).order_by(ScaleEvent.id)).all(),
    )


def _upgrade():
    db.session.remove()
    assert upgrade_schema(db.engine) == LATEST_VERSION
    assert db.session.scalars(select(SchemaVersion.version).order_by(SchemaVersion.version)).all() == [25, LATEST_VERSION]
    return _snapshot()


def test_v25_expands_once_preserving_loans_charging_labels_and_history(application, ten_scales, actors_only):
    employee = actors_only["inspector"]
    employee.role, employee.patrol_category = "packaging_line", None
    db.session.commit()
    staff = connected(application, employee)
    first, second = ten_scales[:2]
    first_tag, second_tag = (f"/scales/tag/{item.qr_token}" for item in (first, second))
    assert submit(staff, scan(staff, first_tag)).status_code == 303
    assert submit(staff, scan(staff, second_tag)).status_code == 303
    assert submit(staff, scan(staff, second_tag), "return").status_code == 303

    first.code, first.name = "PACK-A", "包裝線甲"
    loan, _, receipt = db.session.scalars(select(ScaleEvent).order_by(ScaleEvent.id))
    loan.synced_at = loan.created_at + timedelta(seconds=1)
    receipt.attempts, receipt.retry_at = 1, receipt.created_at + timedelta(minutes=2)
    db.session.commit()
    before, history = _snapshot()
    assert before[0].borrower_id == employee.id and history[0].scale_number == "SC-01"
    assert before[1].charging_until == FIXED_NOW.replace(tzinfo=None) + timedelta(hours=8)

    after, events = _upgrade()
    assert after[:10] == before and events == history
    assert [row.code for row in after[10:]] == [f"SC-{n:02}" for n in range(11, 32)]
    assert all(row.borrower_id is None and row.charging_until is None for row in after[10:])
    assert len({row.qr_token for row in after}) == 31
    assert _upgrade() == (after, history)

    # Original labels still point to the same equipment after both upgrades.
    scan(staff, second_tag)
    assert "08:00:00" in staff.get("/scales/").text
    scan(staff, first_tag)
    page = staff.get("/scales/").text
    assert "PACK-A" in page and "包裝線甲" in page and 'name="action" value="return"' in page


def test_v25_respects_existing_number_in_expansion_range(ten_scales):
    ten_scales[0].code = "SC-11"
    db.session.commit()
    before, _ = _snapshot()
    after, events = _upgrade()
    assert after[:10] == before and not events
    assert [row.code for row in after[10:]] == [f"SC-{n:02}" for n in range(12, 32)]
    assert _upgrade() == (after, events)


def test_v25_intentionally_empty_register_stays_empty(v25):
    assert _upgrade() == ([], [])
    assert _upgrade() == ([], [])
