"""Read-only safety and general affairs aggregates for the management email."""
from collections import Counter
from datetime import datetime, time, timedelta, timezone

from flask import current_app
from sqlalchemy import select
from sqlalchemy.orm import defer, selectinload

from issues import open_issue_condition
from missed import calculate_missed, period_bounds
from models import TAIPEI, Inspection, InspectionIssue, Point, db
from safety_leave import get_safety_leave_dates


def _taipei(reference):
    if not isinstance(reference, datetime):
        raise TypeError("reference must be a datetime")
    return (reference.replace(tzinfo=TAIPEI) if reference.tzinfo is None
            else reference.astimezone(TAIPEI))


def previous_patrol_week(reference):
    """Return the preceding Taipei calendar week's Monday and Friday, inclusive."""
    today = _taipei(reference).date()
    monday = today - timedelta(days=today.weekday() + 7)
    return monday, monday + timedelta(days=4)


def _midnight_utc(day):
    return datetime.combine(day, time.min, TAIPEI).astimezone(timezone.utc).replace(tzinfo=None)


def _missed_rows(start, end, instant):
    count_from = current_app.config["MISSED_START_DATE"]
    if end < count_from:
        return []
    first = max(start, count_from)
    # As in /missed, use due dates and fetch completions even if the period
    # began before the report. Use historical categories, including retired points.
    earliest = min(first.replace(day=1), period_bounds(first, "weekly")[0],
                   period_bounds(first, "three_day")[0])
    points = db.session.scalars(select(Point).options(defer(Point.qr_token), selectinload(Point.schedules))).all()
    completions = db.session.execute(
        select(Inspection.point_id, Inspection.frequency, Inspection.period_key, Inspection.slot)
        .distinct().where(Inspection.period_key.between(earliest.isoformat(), end.isoformat()),
                          Inspection.legacy_unscheduled.is_(False), Inspection.executor_visit.is_(False),
                          Inspection.frequency != "irregular"))
    # An execution alone still leaves exactly one obligation. Its presence
    # only affects the stage label in the detailed report, not the total.
    missed = calculate_missed(points, completions, start, end, instant, count_from=count_from,
                              safety_leave_dates=get_safety_leave_dates(earliest, end))
    # Match the administrator's inspection_team=general filter only for
    # general rows. Historical safety rows survive changes of ownership.
    general_ids = {p.id for p in points if p.inspection_team == "general"}
    return [row for row in missed if row["category"] == "safety"
            or (row["category"] == "general" and row["point_id"] in general_ids)]


def weekly_patrol_data(reference):
    """Use the same scoped rows for the message and both spreadsheet exports.

    An unzoned reference is Taipei time. The reporting window follows that
    reference, while issue status is the current state, as on /issues.
    """
    instant = _taipei(reference)
    start, end = previous_patrol_week(instant)
    with db.session.no_autoflush:
        rows = _missed_rows(start, end, instant)
        issues = (select(Inspection)
            .outerjoin(InspectionIssue, InspectionIssue.inspection_id == Inspection.id)
            .where(open_issue_condition(),
                   db.or_(Inspection.category == "safety",
                          db.and_(Inspection.category == "general",
                                  Inspection.point.has(Point.inspection_team == "general"))),
                   Inspection.created_at >= _midnight_utc(start),
                   Inspection.created_at < _midnight_utc(end + timedelta(days=1))))
        categories = dict(db.session.execute(
            issues.with_only_columns(Inspection.id, Inspection.category)).all())
    missed = Counter(row["category"] for row in rows)
    open_issues = Counter(categories.values())
    stats = {"start": start, "end": end, **{
        category: {"missed": missed[category], "open_issues": open_issues.get(category, 0)}
        for category in ("general", "safety")
    }}
    return stats, rows, issues, set(categories)


def weekly_patrol_stats(reference):
    """Read-only CLI preview, without loading evidence or preparing files."""
    return weekly_patrol_data(reference)[0]
