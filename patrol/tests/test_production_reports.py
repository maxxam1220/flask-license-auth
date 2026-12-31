from datetime import date, datetime, timedelta
from decimal import Decimal
from html import unescape
from io import BytesIO
import re
from urllib.parse import parse_qs, urlsplit

import pytest
from openpyxl import load_workbook

from models import User, db
from production_models import ProductionJob, ProductionRun
from production_reports import DAILY_HEADERS, SEMI_HEADERS, daily_analytics_rows, split_analytics_rows
from test_app import actors_only, application, login, make_test_users, rendered_contexts
from test_postgres_features import postgres_app


DAY = {"date_from": "2026-12-10", "date_to": "2026-12-10"}


@pytest.fixture
def records(actors_only):
    return seed_records(actors_only)


def seed_records(people):
    worker, colleague = people["inspector"], people["colleague"]
    colleague.patrol_category = "general"
    colleague.general_manager_title = True
    job = ProductionJob(name="分裝測試", created_by_id=worker.id)
    other = ProductionJob(name="秤重測試", created_by_id=colleague.id)
    db.session.add_all([job, other])
    db.session.flush()

    def run(person, item, planned, workers, start, end=None, actual=None, defects=None):
        row = ProductionRun(user=person, job=item, planned_quantity=Decimal(planned), workers=workers,
                            started_at=datetime.fromisoformat(start), ended_at=datetime.fromisoformat(end) if end else None,
                            actual_quantity=Decimal(actual) if actual is not None else None,
                            defect_quantity=Decimal(defects) if defects is not None else None)
        db.session.add(row)
        return row

    midnight = run(worker, job, "12.345", 3, "2026-12-09 16:00", "2026-12-09 16:50", "8.5", ".25")
    overnight = run(colleague, job, "2.655", 2, "2026-12-10 15:45", "2026-12-10 16:15", "1.5", ".25")
    ongoing = run(worker, job, "1.5", 1, "2026-12-10 12:00")
    zero = run(colleague, other, "1", 1, "2026-12-10 08:00", "2026-12-10 08:30", "0", "0")
    run(colleague, other, "500", 1, "2026-12-09 15:59:59.999999", "2026-12-09 18:00", "500", "10")
    run(colleague, other, "200", 1, "2026-12-10 16:00")
    db.session.commit()
    return dict(job=job, other=other, midnight=midnight, overnight=overnight, ongoing=ongoing, zero=zero)


def test_personal_history_and_privileged_routes(application, records):
    client = application.test_client()
    assert "/production/login" in client.get("/production/history").location
    login(client)
    with rendered_contexts(application) as rendered:
        response = client.get("/production/history", query_string=DAY)
        assert response.status_code == 200
        assert [row.id for row in rendered[-1][1]["page"].items] == [records["ongoing"].id, records["midnight"].id]
    html = response.get_data(as_text=True)
    assert "2026-12-10 00:00:00" in html and "12.345" in html and "進行中" in html
    assert "秤重測試" not in html
    assert client.get("/production/history", query_string={**DAY, "job_id": records["other"].id}).status_code == 400
    assert client.get("/production/analytics", query_string=DAY).status_code == 403

    login(client, "colleague")
    assert client.get("/production/analytics", query_string=DAY).status_code == 403
    with rendered_contexts(application) as rendered:
        client.get("/production/history", query_string={**DAY, "user_id": records["midnight"].user_id})
        assert {row.id for row in rendered[-1][1]["page"].items} == {records["overnight"].id, records["zero"].id}


def test_manager_summary_matches_detail_across_midnight(application, records):
    client = application.test_client()
    login(client, "manager")
    with rendered_contexts(application) as rendered:
        result = client.get("/production/analytics", query_string={**DAY, "job_id": records["job"].id})
        assert result.status_code == 200
        context = rendered[-1][1]
        assert (context["runs"], context["finished"]) == (3, 2)
        assert [run.id for run in context["report"]] == [records[k].id for k in ("midnight", "ongoing", "overnight")]
        assert [context["work_duration"](run) for run in context["report"]] == ["0:50:00", "—", "0:30:00"]

        html = result.get_data(as_text=True)
        assert "共 3 筆 · 已完工 2 筆 · 進行中 1 筆" in html
        assert '<th scope="col">已完工</th>' in html and '<th scope="col">工時</th>' in html
        assert all(note not in html for note in (
            "依上工日期彙總", "Excel 沿用本次查詢", "投入人次與生產數量包含", "查詢全體人員的報工紀錄"))
        assert "2.94%" in html and "16.67%" in html
        links = [unescape(link) for link in re.findall(r'href="([^"]*/production/history\?[^"]+)"', html)
                 if "run_id=" in link]
        assert len(links) == 3
        for link, key in zip(links, ("midnight", "ongoing", "overnight")):
            details = client.get(link)
            assert details.status_code == 200
            assert [row.id for row in rendered[-1][1]["page"].items] == [records[key].id]
        assert "2026-12-11 00:15:00" in details.get_data(as_text=True)

    zero = client.get("/production/analytics", query_string={**DAY, "job_id": records["other"].id})
    assert zero.status_code == 200 and 'data-label="不良率">—</td>' in zero.get_data(as_text=True)
    assert "沒有符合條件" in client.get("/production/analytics", query_string={
        "date_from": "2026-11-01", "date_to": "2026-11-01"}).get_data(as_text=True)


def test_invalid_report_filters(application, actors_only):
    client = application.test_client()
    login(client, "manager")
    for filters in ({"date_from": "abc"}, {"date_from": "2026-12-11", "date_to": "2026-12-10"},
                    {"date_to": "9999-12-31"}, {"job_id": "abc"}, {"job_id": "999999999999999999999"},
                    {"kind": "unknown"}, {"kind": ["semi", "finished"]}):
        for path in ("history", "analytics", "analytics/export.xlsx"):
            assert client.get(f"/production/{path}", query_string=filters).status_code == 400
    assert client.get("/production/history?run_id=invalid").status_code == 400
    assert "Hãy chọn loại mặt hàng hợp lệ." in client.get("/production/history?kind=invalid").text


def export_link(response):
    assert response.status_code == 200
    return unescape(re.search(r'href="([^"]+)">匯出 Excel</a>', response.get_data(as_text=True))[1])


def read_export(response):
    assert response.status_code == 200
    assert response.mimetype == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    assert "attachment;" in response.headers["Content-Disposition"]
    assert ".xlsx" in response.headers["Content-Disposition"]
    try:
        return load_workbook(BytesIO(response.get_data()), data_only=False)
    finally:
        response.close()


def test_material_run_snapshots_and_legacy_quantities_in_both_tabs(application, records):
    worker = records["midnight"].user
    options = [{"name": "桑葚汁", "unit": "瓶"}, {"name": "桑葚肉", "unit": "包"}]
    job = ProductionJob(name="桑葚", kind="semi", output_options=options, created_by_id=worker.id)
    start = datetime(2026, 12, 10, 2)
    done = ProductionRun(job=job, user=worker, kind="semi", started_at=start, ended_at=start + timedelta(hours=2),
                         planned_quantity=Decimal("12.5"), defect_quantity=Decimal("0.125"), workers=5,
                         output_options=options, output_index=1, output_quantity=31)
    ongoing = ProductionRun(job=job, user=worker, kind="semi", started_at=start + timedelta(hours=2),
                            planned_quantity=Decimal("12.5"), defect_quantity=0, output_options=options)
    records["midnight"].kind, records["midnight"].loss_rate = "semi", Decimal("2.5")
    db.session.add_all([job, done, ongoing])
    db.session.commit()
    # Changing the item or retiring a QR must not move existing runs or change the output.
    job.kind, job.output_options, job.deleted_at = "finished", None, start + timedelta(days=1)
    db.session.commit()

    finished, semi = split_analytics_rows()
    day = date(2026, 12, 10)
    assert finished == [row for row in daily_analytics_rows() if row[10] == "製成品"]
    assert semi == [
        (day, "分裝測試", 1, 0, *(None,) * 7, 3, 50 / 1440, Decimal("12.345"), Decimal("8.5"),
         Decimal(".25"), Decimal(".25") / Decimal("8.5"), Decimal(".025")),
        (day, "桑葚", 1, 0, Decimal("12.5"), Decimal(".125"), Decimal("12.375"), Decimal(".99"),
         "桑葚肉", 31, "包", 5, 2 / 24, *(None,) * 5),
        (day, "桑葚", 0, 1, Decimal("12.5"), 0, Decimal("12.5"), 1, *(None,) * 10),
    ]

    client = application.test_client()
    login(client, "manager")
    with rendered_contexts(application) as rendered:
        result = client.get("/production/analytics", query_string=DAY)
        assert all(run.kind == "finished" for run in rendered[-1][1]["report"])
        assert "原料良率" not in result.text and "損耗率" not in result.text
        assert rendered[-1][1]["through_id"] == ongoing.id
        tab = unescape(re.search(r'href="([^"]+/analytics\?[^"]*kind=semi[^"]*)"', result.text)[1])
        result = client.get(tab)
        assert [row.id for row in rendered[-1][1]["report"]] == [records["midnight"].id, done.id, ongoing.id]
        assert "共 3 筆 · 已完工 2 筆 · 進行中 1 筆" in result.text
        materials, legacy = result.text.split("舊版半成品")
        for value in ("12.375 KG", "0.125 KG", "99.00%", "桑葚肉", "31 包", "2:00:00", "100.00%"):
            assert value in materials
        assert "桑葚汁" not in materials and "損耗率" not in materials and "None" not in materials
        assert "損耗率" in legacy and "2.50%" in legacy and " KG" not in legacy
        details = unescape(re.search(r'href="([^"]+/history\?[^"]*run_id=[^"]*)"', materials)[1])
        assert "99.00%" in client.get(details).text
        assert [row.id for row in rendered[-1][1]["page"].items] == [done.id]

    # The cutoff applies to both sheets, even for downloads from the opposite tab.
    by_job = client.get("/production/analytics", query_string={**DAY, "job_id": job.id})
    assert "沒有符合條件" in by_job.text
    db.session.add(ProductionRun(job=job, user=worker, kind="semi", started_at=start, ended_at=start,
                                 planned_quantity=10, defect_quantity=0, workers=4, output_options=options,
                                 output_index=0, output_quantity=123))
    db.session.commit()
    book = read_export(client.get(export_link(by_job)))
    try:
        stats = book["半成品"]
        assert book["製成品"].max_row == 1
        assert stats.auto_filter.ref == "A1:R3" and stats.freeze_panes == "C2"
        header, first, pending = list(stats.values)
        assert header == SEMI_HEADERS
        assert first == (datetime(2026, 12, 10), "桑葚", 1, 0, 12.5, .125, 12.375, .99,
                         "桑葚肉", 31, "包", 5, timedelta(hours=2), *(None,) * 5)
        assert pending == (datetime(2026, 12, 10), "桑葚", 0, 1, 12.5, 0, 12.5, 1, *(None,) * 10)
        assert stats["H2"].number_format == "0.00%" and stats["M2"].number_format == "[h]:mm:ss"
        assert dict(book["查詢條件"].values)["半成品筆數"] == 2
    finally:
        book.close()

    done.deleted_at = start + timedelta(days=2)
    ongoing.defect_quantity = Decimal("12.5")
    db.session.commit()
    _, corrected = split_analytics_rows()
    assert all(row[8] != "桑葚肉" for row in corrected) and corrected[-1][6:8] == (0, 0)


def test_multiple_outputs_have_numeric_rows_and_one_batch_in_excel_and_sheets(application, actors_only):
    worker = actors_only["inspector"]
    job = ProductionJob(name="桑葚", kind="semi", created_by_id=worker.id)
    start = datetime(2026, 12, 10, 2)
    run = ProductionRun(job=job, user=worker, kind="semi", started_at=start,
                        ended_at=start + timedelta(hours=2), planned_quantity=500, defect_quantity=50,
                        output_options=[dict(name="桑葚汁", unit="瓶"), dict(name="桑葚肉", unit="包")],
                        workers=2, output_index=0, output_quantity=300,
                        additional_outputs=[dict(index=1, quantity=80, workers=3)])
    db.session.add(run)
    db.session.commit()
    _, lines = split_analytics_rows()
    assert lines == [
        (start.date(), "桑葚", 1, 0, 500, 50, 450, Decimal(".9"), "桑葚汁", 300, "瓶", 2, 2/24, *(None,)*5),
        (start.date(), "桑葚", *(None,)*6, "桑葚肉", 80, "包", 3, *(None,)*6)]
    client = application.test_client()
    login(client, "manager")
    report = client.get("/production/analytics", query_string={**DAY, "kind": "semi"})
    assert "共 1 筆 · 已完工 1 筆" in report.text
    book = read_export(client.get(export_link(report)))
    try:
        sheet = book["半成品"]
        assert sheet.auto_filter.ref == "A1:R3"
        assert [cell.value for cell in sheet[2][8:13]] == ["桑葚汁", 300, "瓶", 2, timedelta(hours=2)]
        assert [cell.value for cell in sheet[3]] == [start.replace(hour=0), *lines[1][1:]]
        assert all(sheet[address].data_type == "n" for address in ("J2", "J3", "L2", "L3"))
        criteria = dict(book["查詢條件"].values)
        assert criteria["報工筆數"] == criteria["半成品筆數"] == criteria["已完工筆數"] == 1
    finally:
        book.close()


def test_material_zero_output_rounding_and_excel_text_safety(application, actors_only):
    user = actors_only["inspector"]
    job = ProductionJob(name="新原料", kind="semi", created_by_id=user.id)
    start = datetime(2026, 12, 10, 15, 59)
    run = ProductionRun(job=job, user=user, kind="semi", started_at=start, ended_at=start + timedelta(minutes=15),
                        planned_quantity=800, defect_quantity=799, workers=3, output_index=0, output_quantity=0,
                        output_options=[{"name": "=1+1", "unit": "#N/A"}])
    db.session.add_all([job, run])
    db.session.commit()
    client = application.test_client()
    login(client, "manager")
    report = client.get("/production/analytics", query_string={**DAY, "kind": "semi"})
    assert "0.13%" in report.text and "0 #N/A" in report.text and "損耗率" not in report.text
    book = read_export(client.get(export_link(report)))
    try:
        sheet = book["半成品"]
        assert sheet["H2"].value == .00125 and sheet["M2"].value == timedelta(minutes=15)
        assert sheet["I2"].data_type == sheet["K2"].data_type == "s"
        assert [c.value for c in sheet[2][8:11]] == ["=1+1", 0, "#N/A"]
    finally:
        book.close()


def test_kind_filter_uses_run_snapshot_and_preserves_zero_loss_across_reports(application, records):
    # This item is currently a finished product. Earlier semi-finished runs
    # must remain visible under their original kind, including pending work.
    records["midnight"].kind, records["midnight"].loss_rate = "semi", Decimal("2.50")
    records["ongoing"].kind = "semi"
    records["zero"].kind, records["zero"].loss_rate = "semi", Decimal("0")
    db.session.commit()
    assert records["job"].kind == "finished"
    query = {**DAY, "kind": "semi"}
    client = application.test_client()
    login(client)
    with rendered_contexts(application) as rendered:
        history = client.get("/production/history", query_string=query).text
        assert [row.id for row in rendered[-1][1]["page"].items] == [records["ongoing"].id, records["midnight"].id]
        assert "2.50%" in history and "0.00%" not in history
        assert 'value="semi" selected>半成品(Bán thành phẩm)' in history
        assert re.sub(r"<[^>]*>", "", history.split("<tbody>")[1]).count("半成品(Bán thành phẩm)") == 2
        assert "Tỷ lệ hao hụt" in history
        assert client.get("/production/analytics", query_string=query).status_code == 403

    login(client, "manager")
    with rendered_contexts(application) as rendered:
        result = client.get("/production/analytics", query_string=query)
        assert "共 3 筆 · 已完工 2 筆 · 進行中 1 筆" in result.text
        assert "2.50%" in result.text and "0.00%" in result.text
        assert 'name="kind" value="semi"' in result.text and 'aria-current="page"><span class="production-pair">半成品' in result.text
        assert re.sub(r"<[^>]*>", "", result.text.split("<tbody>")[1]).count("半成品(Bán thành phẩm)") == 3
        detail = unescape(re.search(r'href="([^"]*/production/history\?[^"]*run_id=[^"]+)"', result.text)[1])
        assert parse_qs(urlsplit(detail).query)["kind"] == ["semi"]
        assert "2.50%" in client.get(detail).text
        assert [r.id for r in rendered[-1][1]["page"].items] == [records["midnight"].id]
        finished = client.get("/production/analytics", query_string={**DAY, "kind": "finished"})
        assert [r.id for r in rendered[-1][1]["report"]] == [records["overnight"].id]
        assert 'name="kind" value="finished"' in finished.text and 'aria-current="page"><span class="production-pair">製成品' in finished.text
        assert "2.50%" not in finished.text and "0.00%" not in finished.text

    link = export_link(result)
    assert parse_qs(urlsplit(link).query)["kind"] == ["semi"]
    book = read_export(client.get(link))
    try:
        assert book.active.title == "半成品"
        assert dict(book["查詢條件"].values)["種類"] == "全部種類"
        assert book["製成品"].max_row == 2
        stats = book["半成品"]
        assert "Bán thành phẩm" in book["製成品"]["K1"].comment.text and "Tỷ lệ hao hụt" in stats["R1"].comment.text
        assert [row[17] for row in list(stats.values)[1:]] == [.025, 0, None]
        assert all(row[4:11] == (None,) * 7 for row in list(stats.values)[1:])
        assert all(c.data_type == "n" and c.number_format == "0.00%" for c in stats["R"][1:])
    finally:
        book.close()

    synced = [row[10:] for row in daily_analytics_rows() if row[0] == date(2026, 12, 10)]
    assert synced == [("半成品", Decimal(".025")), ("半成品", Decimal(0)), ("半成品", None), ("製成品", None)]
    records["midnight"].loss_rate = Decimal("100")
    db.session.commit()
    assert daily_analytics_rows()[1][11] == Decimal(1)
    assert "100.00%" in client.get(detail).text


def test_xlsx_matches_filters_and_screen_upper_bound_and_applies_corrections(application, records):
    client = application.test_client()
    login(client, "manager")
    job = records["job"]
    job.name = "=1+1"
    db.session.commit()
    link = export_link(client.get("/production/analytics", query_string={**DAY, "job_id": job.id}))
    assert parse_qs(urlsplit(link).query) == {"date_from": [DAY["date_from"]], "date_to": [DAY["date_to"]],
                                              "job_id": [str(job.id)], "through_id": [str(records["ongoing"].id)],
                                              "kind": ["finished"]}
    # Same-day new entries are beyond the screen's ID boundary. Corrections
    # and soft deletions of entries already in scope apply immediately.
    db.session.add(ProductionRun(job_id=job.id, user_id=records["midnight"].user_id, planned_quantity=500,
                                 workers=6, started_at=datetime(2026, 12, 10, 5), ended_at=datetime(2026, 12, 10, 6),
                                 actual_quantity=400, defect_quantity=100))
    records["overnight"].deleted_at = datetime(2026, 12, 11, 2)
    records["midnight"].actual_quantity = Decimal("8.125")
    db.session.commit()
    workbook = read_export(client.get(link))
    try:
        assert workbook.sheetnames == ["製成品", "半成品", "查詢條件"]
        assert workbook.active.title == "製成品" and workbook["半成品"].max_row == 1
        stats = workbook["製成品"]
        header, row, ongoing = list(stats.rows)
        assert tuple(cell.value for cell in header) == DAILY_HEADERS
        assert [cell.value for cell in row[:8]] == [datetime(2026, 12, 10), "=1+1", 1, 0, 3, 12.345, 8.125, .25]
        assert row[0].is_date and row[1].data_type == "s" and all(cell.data_type == "n" for cell in row[2:9])
        assert row[8].value == pytest.approx(.25 / 8.125) and row[8].number_format == "0.00%"
        assert row[9].number_format == "[h]:mm:ss" and row[9].value == timedelta(minutes=50)
        assert [cell.value for cell in row[10:]] == ["製成品", None]
        assert [cell.value for cell in ongoing] == [
            datetime(2026, 12, 10), "=1+1", 0, 1, 1, 1.5, None, None, None, None, "製成品", None]
        assert stats.auto_filter.ref == "A1:L3" and stats.freeze_panes == "C2"
        meta = {name.value: value for name, value in workbook["查詢條件"].rows}
        for label in ("上工日期起", "上工日期迄"):
            assert meta[label].value == datetime(2026, 12, 10) and meta[label].is_date
        assert meta["匯出時間"].is_date
        assert meta["品項"].data_type == "s" and meta["品項"].value == "=1+1"
        assert meta["種類"].value == "全部種類"
        assert [meta[k].value for k in ("報工筆數", "已完工筆數", "進行中筆數")] == [2, 1, 1]
    finally:
        workbook.close()


def test_xlsx_access_control_empty_cutoff_and_zero_output(application, records):
    client = application.test_client()
    path = "/production/analytics/export.xlsx"
    assert urlsplit(client.get(path).location).path == "/production/login"
    for username in ("inspector", "colleague"):
        login(client, username)
        assert client.get(path, query_string=DAY).status_code == 403
    worker = db.session.scalar(db.select(User).where(User.username == "inspector"))
    worker.role, worker.patrol_category = "production_worker", None
    db.session.commit()
    login(client)
    assert client.get(path, query_string=DAY).status_code == 403

    login(client, "manager")
    empty_day = {"date_from": "2026-12-01", "date_to": "2026-12-01"}
    empty_link = export_link(client.get("/production/analytics", query_string=empty_day))
    assert parse_qs(urlsplit(empty_link).query)["through_id"] == ["0"]
    db.session.add(ProductionRun(job_id=records["job"].id, user_id=worker.id, planned_quantity=1, workers=1,
                                 started_at=datetime(2026, 12, 1, 1), ended_at=datetime(2026, 12, 1, 2),
                                 actual_quantity=0, defect_quantity=0))
    db.session.commit()
    empty = read_export(client.get(empty_link))
    try:
        assert empty["製成品"].max_row == empty["半成品"].max_row == 1
    finally:
        empty.close()

    output = read_export(client.get(path, query_string=empty_day))
    try:
        _, row = list(output["製成品"].rows)
        assert [cell.value for cell in row[2:]] == [1, 0, 1, 1, 0, 0, None, timedelta(hours=1), "製成品", None]
        assert {label: value for label, value in output["查詢條件"].values}["品項"] == "全部品項"
    finally:
        output.close()


def test_soft_deleted_runs_do_not_appear_in_history_personal_job_choices_or_analytics(application, records):
    client = application.test_client()
    for key in ("midnight", "ongoing"):
        records[key].deleted_at = datetime(2026, 12, 11, 0, 1)
    db.session.commit()
    login(client)
    with rendered_contexts(application) as rendered:
        history = client.get("/production/history", query_string=DAY)
        assert history.status_code == 200
        assert not rendered[-1][1]["jobs"] and not rendered[-1][1]["page"].items
    assert client.get("/production/history", query_string={**DAY, "job_id": records["job"].id}).status_code == 400
    login(client, "manager")
    with rendered_contexts(application) as rendered:
        assert client.get("/production/analytics", query_string={**DAY, "job_id": records["job"].id}).status_code == 200
        row, = rendered[-1][1]["report"]
        assert row.id == records["overnight"].id and row.actual_quantity == Decimal("1.5")
        assert rendered[-1][1]["through_id"] == records["overnight"].id
        # An admin may return to the same filter after deleting the final
        # record of a retired QR. No record should reappear or cause a 400.
        records["job"].deleted_at = records["overnight"].deleted_at = datetime(2026, 12, 11, 0, 2)
        db.session.commit()
        for path in ("history", "analytics"):
            response = client.get(f"/production/{path}", query_string={**DAY, "job_id": records["job"].id})
            assert response.status_code == 200 and not rendered[-1][1]["page"].items


def test_postgres_streams_individual_numeric_values_into_excel(postgres_app):
    with postgres_app.app_context():
        people = make_test_users()
        db.session.flush()
        job = ProductionJob(name="#N/A", created_by_id=people["manager"].id)
        db.session.add(job)
        db.session.flush()
        db.session.add(ProductionRun(job_id=job.id, user_id=people["inspector"].id, workers=3,
                                     planned_quantity=Decimal("0.125"), actual_quantity=Decimal("0.1"),
                                     defect_quantity=Decimal("0.025"), started_at=datetime(2026, 12, 9, 16),
                                     ended_at=datetime(2026, 12, 9, 16, 20), kind="semi", loss_rate=Decimal("2.50")))
        db.session.commit()
    client = postgres_app.test_client()
    login(client, "manager")
    report = read_export(client.get("/production/analytics/export.xlsx", query_string=DAY))
    try:
        _, row = list(report["半成品"].rows)
        assert [cell.value for cell in row] == [
            datetime(2026, 12, 10), "#N/A", 1, 0, *([None] * 7), 3, timedelta(minutes=20), .125, .1, .025, .25, .025]
        assert row[1].data_type == "s"
        assert row[16].number_format == row[17].number_format == "0.00%" and row[12].number_format == "[h]:mm:ss"
    finally:
        report.close()


@pytest.mark.parametrize("app_fixture", ["application", "postgres_app"])
def test_daily_item_summary_tracks_current_runs_by_local_start_day(request, app_fixture):
    app = request.getfixturevalue(app_fixture)
    with app.app_context():
        assert daily_analytics_rows() == []
        people = make_test_users()
        db.session.flush()
        rows = seed_records(people)
        rows["job"].name, rows["other"].name = "A 品項", "B 品項"
        rows["overnight"].finished_recorded_at = datetime(2026, 12, 12, 3)
        db.session.commit()
        assert DAILY_HEADERS == ("日期", "品項", "已完工", "進行中", "投入人次", "生產數量", "實際投入量", "不良數量",
                                 "不良率", "工時", "種類", "損耗率")
        day9, day10, day11 = (date(2026, 12, n) for n in (9, 10, 11))
        expected = [
            (day9, "B 品項", 1, 0, 1, 500, 500, 10, Decimal(".02"), 2 / 24, "製成品", None),
            (day10, "A 品項", 1, 0, 3, Decimal("12.345"), Decimal("8.5"), Decimal(".25"),
             Decimal(".25") / Decimal("8.5"), 50 / 1440, "製成品", None),
            (day10, "B 品項", 1, 0, 1, 1, 0, 0, None, 30 / 1440, "製成品", None),
            (day10, "A 品項", 0, 1, 1, Decimal("1.5"), None, None, None, None, "製成品", None),
            (day10, "A 品項", 1, 0, 2, Decimal("2.655"), Decimal("1.5"), Decimal(".25"),
             Decimal(".25") / Decimal("1.5"), 30 / 1440, "製成品", None),
            (day11, "B 品項", 0, 1, 1, 200, None, None, None, None, "製成品", None),
        ]
        assert daily_analytics_rows() == expected

        # A correction changes the item's start day and input amount. A late
        # completion keeps its own start day. Soft-deleted output disappears.
        rows["ongoing"].started_at = datetime(2025, 1, 1, 0, 20)
        rows["ongoing"].planned_quantity = Decimal("3.125")
        rows["midnight"].deleted_at = datetime(2026, 12, 13, 2)
        rows["overnight"].actual_quantity = Decimal("2.5")
        db.session.commit()
        expected = [
            (date(2025, 1, 1), "A 品項", 0, 1, 1, Decimal("3.125"), None, None, None, None, "製成品", None),
            expected[0], expected[2],
            (day10, "A 品項", 1, 0, 2, Decimal("2.655"), Decimal("2.5"), Decimal(".25"), Decimal(".1"), 30 / 1440,
             "製成品", None),
            expected[-1],
        ]
        synced = daily_analytics_rows()
        assert synced == expected

        # Compare the destination's day rows with the same date in the UI.
        client = app.test_client()
        login(client, "manager")
        with rendered_contexts(app) as rendered:
            assert client.get("/production/analytics", query_string=DAY).status_code == 200
            context = rendered[-1][1]
            ui = context["report"]
        assert [row[1:9] for row in synced if row[0] == day10] == [
            (r.job.name, int(r.ended_at is not None), int(r.ended_at is None), r.workers, r.planned_quantity,
             r.actual_quantity, r.defect_quantity, context["defect_rate"](r)) for r in ui]
        assert [context["work_duration"](r) for r in ui] == ["0:30:00", "0:30:00"]


def test_paged_runs_keep_duplicate_rows_total_counts_and_elapsed_work_time(application, actors_only):
    employee = actors_only["inspector"]
    job = ProductionJob(name="重複報工", created_by_id=employee.id)
    db.session.add(job)
    db.session.flush()
    start = datetime(2026, 12, 10)
    runs = [ProductionRun(job=job, user=employee, started_at=start, ended_at=start + timedelta(hours=2),
                          workers=5, planned_quantity=10, actual_quantity=8, defect_quantity=2) for _ in range(50)]
    pending = ProductionRun(job=job, user=employee, started_at=start, workers=5, planned_quantity=10)
    long_run = ProductionRun(job=job, user=employee, started_at=start, ended_at=start + timedelta(hours=28, milliseconds=500),
                             workers=3, planned_quantity=1, actual_quantity=0, defect_quantity=0)
    db.session.add_all([*runs, pending, long_run])
    db.session.commit()
    synced = daily_analytics_rows()
    assert len(synced) == 52
    assert synced[:50] == [(date(2026, 12, 10), job.name, 1, 0, 5, 10, 8, 2, Decimal(".25"), 2 / 24, "製成品", None)] * 50
    assert synced[50][9] is None and synced[51][9] == (28 * 3600 + 1) / 86400

    client = application.test_client()
    login(client, "manager")
    for path in ("history", "analytics"):
        html = client.get(f"/production/{path}", query_string={**DAY, "kind": "finished"}).text
        next_page = unescape(re.search(r'rel="next" href="([^"]+)"', html)[1])
        assert parse_qs(urlsplit(next_page).query)["kind"] == ["finished"]
    for number, expected in ((1, runs), (2, [pending, long_run])):
        with rendered_contexts(application) as rendered:
            assert client.get("/production/analytics", query_string={**DAY, "page": number}).status_code == 200
            context = rendered[-1][1]
            page = context["page"]
            assert (page.page, page.pages, page.total, context["runs"], context["finished"]) == (number, 2, 52, 52, 51)
            assert [r.id for r in page.items] == [r.id for r in expected]
            assert context["work_duration"](long_run) == "28:00:01"
            assert context["work_duration"](runs[0]) == "2:00:00"
    export = read_export(client.get("/production/analytics/export.xlsx", query_string=DAY))
    try:
        stats = list(export["製成品"].values)
        assert len(stats) == 53 and stats[1:51] == [stats[1]] * 50
        assert [r[9] for r in (stats[1], stats[51], stats[52])] == [
            timedelta(hours=2), None, timedelta(hours=28, seconds=1)]
    finally:
        export.close()


def test_history_run_id_obeys_ownership_date_and_cutoff(application, records):
    client = application.test_client()
    login(client)
    peer_id = records["overnight"].id
    own_id = records["midnight"].id
    for selection in ({"run_id": peer_id}, {"run_id": own_id, "through_id": 0},
                      {"run_id": own_id, "date_from": "2026-12-11", "date_to": "2026-12-11"}):
        with rendered_contexts(application) as rendered:
            response = client.get("/production/history", query_string={**DAY, **selection})
            assert response.status_code == 200 and not rendered[-1][1]["page"].items
    records["midnight"].deleted_at = datetime(2026, 12, 12)
    db.session.commit()
    with rendered_contexts(application) as rendered:
        assert client.get("/production/history", query_string={**DAY, "run_id": own_id}).status_code == 200
        assert not rendered[-1][1]["page"].items


def test_defect_percentage_rounds_half_up_without_losing_precision_in_exports(application, records):
    run = records["midnight"]
    run.actual_quantity, run.defect_quantity = Decimal("800"), Decimal("1")
    db.session.commit()
    client = application.test_client()
    login(client, "manager")
    report = client.get("/production/analytics", query_string=DAY)
    assert 'data-label="不良率">0.13%</td>' in report.text
    assert daily_analytics_rows()[1][8] == Decimal("0.00125")
    book = read_export(client.get(export_link(report)))
    try:
        defect = book["製成品"]["I2"]
        assert defect.value == .00125 and defect.number_format == "0.00%"
    finally:
        book.close()


def test_history_actions_keep_selection_and_stale_last_page_recovers_after_deletion(application, actors_only):
    user = actors_only["manager"]
    job = ProductionJob(name="報工分頁", created_by_id=user.id)
    db.session.add(job)
    db.session.flush()
    start = datetime(2026, 12, 10, 5)

    def finished():
        return ProductionRun(job=job, user=user, started_at=start, ended_at=start, planned_quantity=1,
                             workers=1, actual_quantity=1, defect_quantity=0, kind="semi", loss_rate=0)

    rows = [finished() for _ in range(51)]
    db.session.add_all(rows)
    db.session.commit()
    client = application.test_client()
    login(client, "manager")
    filters = {**DAY, "job_id": str(job.id), "kind": "semi"}
    links = []
    for path in ("history", "analytics"):
        html = client.get(f"/production/{path}", query_string=filters).text
        links.append(unescape(re.search(r'rel="next" href="([^"]+)"', html)[1]))
    expected = {**filters, "through_id": str(rows[-1].id), "page": "2"}
    for extra in ({}, {"run_id": rows[0].id, "page": "1"}):
        page = client.get("/production/history", query_string={**expected, **extra})
        for action in ("edit", "delete"):
            href = unescape(re.search(rf'href="([^"]+/history/{rows[0].id}/{action}\?[^"]+)"', page.text)[1])
            assert parse_qs(urlsplit(href).query) == {k: [v] for k, v in {**expected, "page": extra.get("page", "2")}.items()}

    rows[0].deleted_at = start
    newer = finished()
    db.session.add(newer)
    db.session.commit()
    for link in links:
        with rendered_contexts(application) as rendered:
            assert client.get(link).status_code == 200
            page = rendered[-1][1]["page"]
            assert (page.page, page.total, page.pages) == (1, 50, 1)
            assert {r.id for r in page.items} == {r.id for r in rows[1:]}
    for row in rows:
        row.deleted_at = start
    db.session.commit()
    for link in links:
        result = client.get(link)
        assert result.status_code == 200 and "沒有符合條件" in result.text
