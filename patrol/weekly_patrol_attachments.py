"""Build the digest and its two private Excel attachments from one snapshot."""
from flask import current_app
from sqlalchemy import func

from issue_export import build_issue_workbook, build_missed_workbook
from issue_snapshot import ISSUE_EXPORT_SLOT, load_issue_exports
from models import Inspection, InspectionIssue, db
from weekly_patrol_stats import _taipei, weekly_patrol_data


def build_weekly_report(reference):
    instant = _taipei(reference)
    with ISSUE_EXPORT_SLOT:
        # Use our own session and release row locks before processing images.
        with current_app.app_context(), db.session.begin():
            if db.engine.dialect.name == "postgresql":
                db.session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            stats, missed, query, ids = weekly_patrol_data(instant)
            exports = load_issue_exports(query, func.coalesce(InspectionIssue.opened_at, Inspection.created_at))
            if {row.inspection_id for row in exports} != ids or any(
                    row.status != "open" or row.responsible_team not in ("總務", "職安") for row in exports):
                raise RuntimeError("Issue snapshot changed, rebuild the weekly report")
        start, end = stats["start"], stats["end"]
        suffix = f"{start:%Y%m%d}-{end:%Y%m%d}.xlsx"
        description = f"未結案　總務（不含工務）、職安　回報日期 {start:%Y/%m/%d} ～ {end:%Y/%m/%d}"
        with build_issue_workbook(exports, generated_at=instant, filter_description=description) as evidence:
            return stats, ((f"漏打查詢_{suffix}", build_missed_workbook(missed)),
                           (f"異常追蹤_{suffix}", evidence.read()))
