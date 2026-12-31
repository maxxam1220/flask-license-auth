"""Open the actual weekly spreadsheets using isolated SQLite records only."""
from datetime import datetime, timedelta
from io import BytesIO

from openpyxl import load_workbook

from checklist_catalog import validate_checklist
from checklist_records import encode_checklist
from issue_export import OVERVIEW_HEADERS
from models import TAIPEI, Inspection, InspectionPhoto, IssueEvent, IssueEventPhoto, db
from test_app import application, make_test_users, seeded  # noqa: F401
from test_features import feature_point, png
from test_postgres_features import postgres_app  # noqa: F401
from test_weekly_patrol_stats import _report_row
from weekly_patrol_attachments import build_weekly_report
from weekly_patrol_stats import weekly_patrol_stats


REFERENCE = datetime(2027, 1, 4, 9, tzinfo=TAIPEI)
MONDAY = datetime(2026, 12, 28, tzinfo=TAIPEI)
HEADERS = ("應完成日期", "樓層", "點位編號", "點位名稱")


def _report():
    stats, files = build_weekly_report(REFERENCE)
    assert stats == weekly_patrol_stats(REFERENCE)
    assert [name for name, _ in files] == ["漏打查詢_20261228-20270101.xlsx", "異常追蹤_20261228-20270101.xlsx"]
    missed, issues = [load_workbook(BytesIO(data)) for _, data in files]
    assert missed.sheetnames == ["總務", "職安"]
    for sheet, key in zip(missed, ("general", "safety")):
        assert tuple(cell.value for cell in sheet[1]) == HEADERS
        assert sheet.max_row - 1 == stats[key]["missed"]
    assert issues.sheetnames == ["異常總表", "照片與處理歷程"]
    summary, detail = issues.worksheets
    count = stats["general"]["open_issues"] + stats["safety"]["open_issues"]
    assert summary["A1"].value == "巡檢異常追蹤"
    assert summary["A2"].value == f"共 {count} 件　未結案 {count} 件"
    assert tuple(c.value for c in summary[3]) == OVERVIEW_HEADERS
    assert summary.max_row == 3 + max(1, count)
    assert summary.freeze_panes == "E4"
    assert summary.auto_filter.ref == f"A3:O{3 + count}"
    assert summary.print_title_rows == "$1:$3"
    assert summary.print_area == f"'異常總表'!$A$1:$O${summary.max_row}"
    for row in range(4, 4 + count):
        target = summary[f"O{row}"].hyperlink.location
        assert target.startswith("'照片與處理歷程'!A")
        anchor = detail[target.split("!")[1]]
        assert anchor.value == f"異常案件 #{summary.cell(row, 1).value}"
        assert detail[f"A{anchor.row + 1}"].hyperlink.location == f"'異常總表'!A{row}"
    return stats, missed, issues


def test_empty_report_still_attaches_both_workbooks(application):
    stats, missed, issues = _report()
    assert all(ws.max_row == 1 for ws in missed)
    assert stats["general"] == stats["safety"] == {"missed": 0, "open_issues": 0}
    assert "沒有異常案件" in issues.active["A4"].value


def test_postgres_open_case_and_missed_totals_are_consistent(postgres_app):
    with postgres_app.app_context():
        inspector = make_test_users()["inspector"]
        point = feature_point(frequency="daily", category="safety", code="1F-A01")
        _report_row(inspector, point, MONDAY)
        db.session.commit()
        stats, missed, issues = _report()
        assert stats["safety"] == {"missed": 3, "open_issues": 1}
        assert missed["職安"].max_row == 4
        assert issues.active["D4"].value == "1F-A01"
        assert issues.active["H4"].value == "未結案"


def test_each_missed_round_has_a_date_and_literal_point_identifiers(application):
    point = feature_point(frequency="daily2", category="general", code="0007")
    point.name = "=1+1"
    db.session.commit()
    _, missed, _ = _report()
    rows = list(missed["總務"].iter_rows(min_row=2))
    # Two rounds on each weekday excluding New Year's Day, with no round column.
    assert sorted(r[0].value.day for r in rows) == [28, 28, 29, 29, 30, 30, 31, 31]
    for row in rows:
        assert row[0].is_date and row[3].data_type == "s"
        assert tuple(c.value for c in row[1:]) == ("1M", "0007", "=1+1")


def test_same_window_scope_and_reopened_case_evidence(application, seeded):
    user, safety = seeded["inspector"], seeded["daily"]
    engineering = feature_point(frequency="daily", category="general")
    engineering.inspection_team = "engineering"
    general = feature_point(frequency="daily", category="general", code="A4M-W01", floor=14)
    general.name = "4M女廁所-甲"
    saturday = MONDAY + timedelta(days=5)
    _report_row(user, safety, MONDAY - timedelta(seconds=1))
    _report_row(user, safety, MONDAY, status="legacy")
    _report_row(user, safety, MONDAY + timedelta(days=1), status="resolved")
    _report_row(user, safety, saturday)
    _report_row(user, engineering, MONDAY)
    _report_row(user, general, saturday - timedelta(seconds=1))
    record = db.session.scalars(db.select(Inspection).filter_by(point_id=general.id)).one()
    record.checklist_data = encode_checklist(validate_checklist(general, ["toilet.floor"]))
    data = png().getvalue()
    photo = dict(data=data, size_bytes=len(data), width=20, height=20, mime_type="image/png")
    record.photos.append(InspectionPhoto(**photo))
    actor = dict(actor_id=user.id, actor_name=user.display_name)
    record.issue.events.extend([
        IssueEvent(**actor, action="resolved", note="完成清理", photos=[IssueEventPhoto(**photo)],
                   created_at=record.created_at + timedelta(hours=1)),
        IssueEvent(**actor, action="reopened", note="需再次改善", created_at=record.created_at + timedelta(hours=2)),
    ])
    db.session.commit()

    stats, missed, issues = _report()
    assert stats["general"] == {"missed": 4, "open_issues": 1}
    assert stats["safety"] == {"missed": 2, "open_issues": 1}
    assert {cell.value for cell in missed["總務"]["C"][1:]} == {"A4M-W01"}
    summary, detail = issues.worksheets
    assert sorted((r[1], r[3], r[7]) for r in summary.iter_rows(min_row=4, values_only=True)) == sorted([
        ("總務", "A4M-W01", "未結案"), ("職安", "1F-A01", "未結案")])
    assert len(detail._images) == 2
    assert {"☑ 地面清潔", "完成清理", "需再次改善"} <= {cell.value for row in detail for cell in row}
