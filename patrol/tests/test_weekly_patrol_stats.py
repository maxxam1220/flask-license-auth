"""Management report parity with the two inspector reporting screens."""
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import event

from models import TAIPEI, Inspection, InspectionIssue, Point, PointSchedule, db
from safety_leave import SafetyLeaveExclusion
from test_app import application, app_module, login, rendered_contexts, seeded  # noqa: F401
from test_features import feature_point
from test_workflow_checkin import payload, team
from weekly_patrol_stats import previous_patrol_week, weekly_patrol_stats


@pytest.mark.parametrize("reference", [
    datetime(2027, 1, 4, 9), datetime(2027, 1, 3, 16, tzinfo=timezone.utc),
    datetime(2027, 1, 10, 23, 59, tzinfo=TAIPEI),
])
def test_previous_week_uses_taipei_even_across_year_boundary(reference):
    assert previous_patrol_week(reference) == (date(2026, 12, 28), date(2027, 1, 1))


def test_no_data_returns_zero_totals(application):
    assert weekly_patrol_stats(datetime(2026, 11, 23, 9)) == {
        "start": date(2026, 11, 16), "end": date(2026, 11, 20),
        "general": {"missed": 0, "open_issues": 0}, "safety": {"missed": 0, "open_issues": 0},
    }


def _report_row(user, point, local, *, status="open", slot="any"):
    utc = local.astimezone(timezone.utc).replace(tzinfo=None)
    row = Inspection(user_id=user.id, point_id=point.id, point_code=point.code, point_name=point.name,
                     point_floor=point.floor, category=point.category, frequency=point.frequency,
                     created_at=utc, period_key=local.date().isoformat(), slot=slot,
                     is_abnormal=bool(status), note="excluded from email")
    if status == "open":
        row.issue = InspectionIssue(status="open", opened_at=utc)
    elif status == "resolved":
        row.issue = InspectionIssue(status="resolved", opened_at=utc, resolved_at=utc + timedelta(days=2),
                                    resolved_by_id=user.id, resolved_by_name=user.display_name)
    db.session.add(row)


def test_report_matches_admin_weekday_filters_and_is_read_only(application, seeded, monkeypatch):
    now = datetime(2027, 1, 4, 9, tzinfo=TAIPEI)
    monkeypatch.setattr(app_module, "now_utc", lambda: now)
    monday = datetime(2026, 12, 28, tzinfo=TAIPEI)
    saturday = monday + timedelta(days=5)
    user = seeded["inspector"]
    daily = seeded["daily"]
    engine = feature_point(frequency="daily", category="general")
    engine.inspection_team = "engineering"
    general = feature_point(frequency="daily", category="general", code="1F-G001")
    # Include a Monday-midnight legacy abnormal row and a Friday holiday
    # report. Neither the prior Sunday nor the following Saturday belongs.
    _report_row(user, daily, monday - timedelta(microseconds=1))
    _report_row(user, daily, monday, status="legacy")
    _report_row(user, daily, monday + timedelta(days=1), status="resolved")
    _report_row(user, daily, saturday)
    _report_row(user, general, saturday - timedelta(microseconds=1))
    _report_row(user, engine, monday)
    _report_row(user, engine, monday + timedelta(days=1))
    db.session.add(SafetyLeaveExclusion(date_from=date(2026, 12, 30), date_to=date(2026, 12, 30),
                                        created_by=user.id))
    db.session.commit()
    statements = []

    def capture(conn, cursor, statement, *args):
        statements.append(statement.lower())

    event.listen(db.engine, "before_cursor_execute", capture)
    try:
        stats = weekly_patrol_stats(now)
    finally:
        event.remove(db.engine, "before_cursor_execute", capture)
    assert statements and all(statement.startswith("select") for statement in statements)
    assert not any("patrol_inspections.note" in s or "photo" in s or "qr_token" in s for s in statements)
    assert stats["general"] == {"missed": 4, "open_issues": 1}
    # Mon and Tue attended, Wed leave, Thu missed, Fri public holiday.
    # The flexible weekly point only falls due on Sunday.
    assert stats["safety"] == {"missed": 1, "open_issues": 1}
    client = application.test_client()
    login(client, "manager")
    for category in ("general", "safety"):
        query = f"?category={category}&date_from={stats['start']}&date_to={stats['end']}"
        if category == "general":
            query += "&inspection_team=general"
        with rendered_contexts(application) as rendered:
            assert client.get("/missed" + query).status_code == 200
            assert stats[category]["missed"] == rendered[-1][1]["totals"]["missed"]
            assert client.get("/issues" + query + "&status=open").status_code == 200
            assert stats[category]["open_issues"] == rendered[-1][1]["pagination"]["total"]


def test_count_from_historical_categories_and_rounds(application, seeded):
    application.config["MISSED_START_DATE"] = date(2026, 11, 18)
    point = seeded["daily"]
    point.category = "general"
    point.frequency = "daily2"
    point.schedules.append(PointSchedule(effective_date=date(2026, 11, 19), category="general",
                                         frequency="daily2", active=True))
    _report_row(seeded["manager"], point, datetime(2026, 11, 19, 8, tzinfo=TAIPEI), slot="am")
    db.session.commit()
    stats = weekly_patrol_stats(datetime(2026, 11, 23, 9))
    assert stats["safety"] == {"missed": 1, "open_issues": 0}
    assert stats["general"] == {"missed": 3, "open_issues": 1}
    assert weekly_patrol_stats(datetime(2026, 11, 16, 9))["safety"]["missed"] == 0


def test_safety_history_remains_even_after_transfer_to_engineering(application, seeded):
    point = seeded["daily"]
    _report_row(seeded["inspector"], point, datetime(2026, 11, 16, 9, tzinfo=TAIPEI))
    point.category = "general"
    point.inspection_team = "engineering"
    point.schedules.append(PointSchedule(effective_date=date(2026, 11, 19), category="general",
                                         frequency="daily", active=True))
    _report_row(seeded["manager"], point, datetime(2026, 11, 19, 8, tzinfo=TAIPEI))
    db.session.commit()
    stats = weekly_patrol_stats(datetime(2026, 11, 23, 9))
    assert stats["safety"] == {"missed": 2, "open_issues": 1}
    assert stats["general"] == {"missed": 0, "open_issues": 0}


def test_two_stage_execution_still_requires_inspection_and_shared_completion(application, monkeypatch):
    now = datetime(2026, 11, 18, 9, tzinfo=TAIPEI)
    monkeypatch.setattr(app_module, "now_utc", lambda: now)
    executor, inspector, peer, _, url, *_ = team(application)
    points = db.session.scalars(db.select(Point).order_by(Point.id)).all()
    for point, frequency in zip(points, ("weekly_wed", "weekly_fri", "irregular")):
        point.frequency = point.schedules[0].frequency = frequency
        point.created_at = datetime(2026, 1, 1)
    db.session.commit()
    next_monday = now + timedelta(days=5)
    for client, expected in ((executor, 2), (inspector, 1), (peer, 1)):
        response = client.post(url + "/confirm", data=payload(client, url))
        assert response.status_code == 302
        assert weekly_patrol_stats(next_monday)["general"] == {"missed": expected, "open_issues": 0}
