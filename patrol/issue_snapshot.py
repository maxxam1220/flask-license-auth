"""Build the same detached evidence snapshot for authorized downloads and weekly mail."""
from threading import BoundedSemaphore
from types import SimpleNamespace

from sqlalchemy import select
from sqlalchemy.orm import lazyload, selectinload

from checklist_records import checklist_text
from domain import category_label, floor_label
from issues import issue_state
from models import (Inspection, InspectionIssue, InspectionPhoto, IssueEvent, IssueEventPhoto,
                    PatrolExecution, Point, User, db)
from patrol_access import can_access_point, can_view_general_team


ISSUE_EXPORT_SLOT = BoundedSemaphore(1)


def snapshot_reporter(record, actor):
    if record.user_name:
        return record.user_name
    if can_view_general_team(actor) and record.user_id != actor.id:
        return f"人員 {record.user_id}"
    return record.user.display_name


def snapshot_location(record, actor):
    code, name, floor = record.point_code, record.point_name, record.point_floor
    if not code or not name or floor is None:
        current = record.point
        # The weekly report has no request actor. Never fill a missing legacy
        # label from a point reassigned to another department or to engineering.
        if current and (can_access_point(actor, current) if actor is not None else
                        current.category == record.category and current.inspection_team == "general"):
            code = code or current.code
            name = name or current.name
            floor = current.floor if floor is None else floor
    return SimpleNamespace(code=code or f"#{record.point_id}", name=name or "歷史巡檢點",
                           floor=floor_label(floor) if floor is not None else "未記錄")


def point_team_key(item):
    get = item.get if isinstance(item, dict) else lambda key, default=None: getattr(item, key, default)
    category = get("category", "uncategorized")
    if category != "general":
        return category
    team = get("inspection_team")
    if team is None:
        point = get("point")
        if point is None and get("point_id"):
            point = db.session.get(Point, get("point_id"))
        team = getattr(point, "inspection_team", "general")
    return "engineering" if team == "engineering" else "general"


def point_team_label(item):
    key = point_team_key(item)
    return "工務" if key == "engineering" else category_label(key)


def load_issue_exports(query, order_time, *, actor=None):
    """Read an already scoped Inspection query, never widening its filters.

    HTTP callers must pass the viewer. The scheduled report supplies its own
    department and date constraints. Callers hold ISSUE_EXPORT_SLOT through
    XLSX encoding and end the read transaction before encoding the workbook.
    """
    from issue_export import (ExportEvent, ExportIssue, ExportLimitError, ExportPhoto,
                              MAX_EXPORT_ISSUES, MAX_EXPORT_PHOTOS, MAX_SOURCE_PHOTO_BYTES)

    ordered = query.order_by(order_time.desc(), Inspection.id.desc())
    ids = list(db.session.scalars(ordered.with_only_columns(Inspection.id).limit(MAX_EXPORT_ISSUES + 1)))
    if not ids:
        return []
    if len(ids) > MAX_EXPORT_ISSUES:
        raise ExportLimitError(f"單次最多匯出 {MAX_EXPORT_ISSUES} 件異常。請縮小回報日期、樓層或狀態後再匯出。")
    # Resolve/reopen operations take FOR UPDATE on the same inspection,
    # including legacy cases that have no InspectionIssue row yet.
    db.session.execute(select(Inspection.id).where(Inspection.id.in_(ids))
                       .order_by(Inspection.id).with_for_update(read=True)).all()
    original_count, original_size = db.session.execute(select(
        db.func.count(InspectionPhoto.id), db.func.coalesce(db.func.sum(InspectionPhoto.size_bytes), 0)
    ).where(InspectionPhoto.inspection_id.in_(ids))).one()
    treatment_count, treatment_size = db.session.execute(select(
        db.func.count(IssueEventPhoto.id), db.func.coalesce(db.func.sum(IssueEventPhoto.size_bytes), 0)
    ).join(IssueEvent).where(IssueEvent.inspection_id.in_(ids))).one()
    if original_count + treatment_count > MAX_EXPORT_PHOTOS or original_size + treatment_size > MAX_SOURCE_PHOTO_BYTES:
        raise ExportLimitError("這次匯出的照片超過 500 張或 50 MB，請縮小回報日期、樓層或狀態後再匯出。")
    rows = db.session.scalars(ordered.where(Inspection.id.in_(ids)).options(
        lazyload(Inspection.offline_submission),
        selectinload(Inspection.photos).undefer(InspectionPhoto.data),
        selectinload(Inspection.issue).selectinload(InspectionIssue.events)
            .selectinload(IssueEvent.photos).undefer(IssueEventPhoto.data),
        selectinload(Inspection.point).load_only(Point.code, Point.name, Point.floor,
                                               Point.category, Point.inspection_team),
        selectinload(Inspection.user).load_only(User.display_name),
        selectinload(Inspection.execution).load_only(PatrolExecution.checklist_data)
            .lazyload(PatrolExecution.offline_submission),
    )).all()
    exports = []
    for row in rows:
        location = snapshot_location(row, actor)
        issue = row.issue
        exports.append(ExportIssue(
            inspection_id=row.id, point_code=location.code, point_name=location.name, floor=location.floor,
            responsible_team=point_team_label(row), reporter=snapshot_reporter(row, actor), reported_at=row.created_at,
            status=issue_state(row), note=row.note or "",
            photos=tuple(ExportPhoto(photo.data, f"回報照片 {index}") for index, photo in enumerate(row.photos, 1)),
            events=tuple(ExportEvent(event.action, event.actor_name, event.created_at, event.note,
                         tuple(ExportPhoto(photo.data, f"處理後照片 {index}") for index, photo in enumerate(event.photos, 1)))
                         for event in issue.events) if issue else (),
            resolved_by=issue.resolved_by_name if issue else "", resolved_at=issue.resolved_at if issue else None,
            resolution_note=issue.resolution_note if issue else "", checklist=checklist_text(row),
            execution_checklist=checklist_text(row.execution) if row.execution else ""))
    return exports
