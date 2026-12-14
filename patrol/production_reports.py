"""Production reporting uses the Taiwan date on which each run started."""
from datetime import date, datetime, time, timedelta, timezone
from tempfile import SpooledTemporaryFile

from flask import abort, g, render_template, request, send_file
from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import joinedload

from models import TAIPEI, db
from production_models import ProductionJob, ProductionRun


DAILY_HEADERS = ("日期", "品項", "已完工", "進行中", "投入人次", "生產數量", "實際投入量", "不良數量", "不良率")


def can_manage_reports(user):
    return bool(user and user.role == "admin")


def _positive_id(raw):
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 10 or not 0 < int(raw) <= 2147483647:
        abort(400, description="查詢編號無效。")
    return int(raw)


def _report_selection(*, show_choices=True):
    today = datetime.now(TAIPEI).date()
    try:
        first = date.fromisoformat(request.args["date_from"]) if "date_from" in request.args else today - timedelta(days=29)
        last = date.fromisoformat(request.args["date_to"]) if "date_to" in request.args else today
        start = datetime.combine(first, time.min, TAIPEI).astimezone(timezone.utc).replace(tzinfo=None)
        stop = datetime.combine(last + timedelta(days=1), time.min, TAIPEI).astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        abort(400, description="請輸入有效的起訖日期。")
    if first > last:
        abort(400, description="開始日期必須早於或等於結束日期。")

    filters = {"date_from": first.isoformat(), "date_to": last.isoformat()}
    conditions = [ProductionRun.deleted_at.is_(None), ProductionRun.started_at >= start, ProductionRun.started_at < stop]
    jobs_query = select(ProductionJob.id, ProductionJob.name)
    if not can_manage_reports(g.user):
        conditions.append(ProductionRun.user_id == g.user.id)
        jobs_query = jobs_query.where(select(ProductionRun.id).where(
            ProductionRun.job_id == ProductionJob.id, ProductionRun.user_id == g.user.id,
            ProductionRun.deleted_at.is_(None)).exists())
    job_id = None
    if raw_job := request.args.get("job_id"):
        job_id = _positive_id(raw_job)
        conditions.append(ProductionRun.job_id == job_id)
        filters["job_id"] = job_id
    if not show_choices:
        jobs_query = jobs_query.where(ProductionJob.id == job_id)
    jobs = db.session.execute(jobs_query.order_by(ProductionJob.name, ProductionJob.id)).all() if show_choices or job_id else []
    if job_id and not any(job.id == job_id for job in jobs):
        abort(400, description="請選擇清單內的品項。")

    # An empty result gets a real upper bound too, so its export stays empty
    # if a matching run comes in before the download. Corrections and deletes
    # of existing rows still take effect when the report is read again.
    if "through_id" in request.args:
        supplied = request.args["through_id"]
        bound = 0 if supplied == "0" else _positive_id(supplied)
    else:
        bound = db.session.scalar(select(func.max(ProductionRun.id)).where(*conditions)) or 0
    filters["through_id"] = bound
    conditions.append(ProductionRun.id <= bound)
    return filters, conditions, jobs


def _analytics_query(conditions, *, day=None):
    by_day = (day.label("work_day"),) if day is not None else ()
    finished = ProductionRun.ended_at.is_not(None)
    return (select(
        *by_day, ProductionJob.id, ProductionJob.name,
        func.count(ProductionRun.id).label("runs"),
        func.count(ProductionRun.ended_at).label("finished"),
        func.sum(ProductionRun.workers).label("workers"),
        func.sum(ProductionRun.planned_quantity).label("planned"),
        func.sum(ProductionRun.actual_quantity).filter(finished).label("actual"),
        func.sum(ProductionRun.defect_quantity).filter(finished).label("defects"),
    ).select_from(ProductionRun).join(ProductionJob, ProductionJob.id == ProductionRun.job_id)
        .where(*conditions).group_by(*by_day, ProductionJob.id, ProductionJob.name)
        .order_by(*by_day, ProductionJob.name, ProductionJob.id))


def _sqlite_taipei_day(utc_timestamp):
    instant = datetime.fromisoformat(utc_timestamp).replace(tzinfo=timezone.utc)
    return instant.astimezone(TAIPEI).date().isoformat()


def _defect_rate(row):
    return row.defects / row.actual if row.actual else None


def daily_analytics_rows():
    """Return all current, undeleted daily item totals for an authorized sync."""
    connection = db.session.connection()
    if connection.dialect.name == "sqlite":
        # SQLite has no IANA timezone conversion. Use the same local calendar
        # as the range filters, without rounding instants just before midnight.
        connection.connection.driver_connection.create_function("production_taipei_day", 1, _sqlite_taipei_day)
        day = func.production_taipei_day(ProductionRun.started_at, type_=Date)
    else:
        local_time = func.timezone(TAIPEI.key, func.timezone("UTC", ProductionRun.started_at))
        day = cast(local_time, Date)
    query = _analytics_query([ProductionRun.deleted_at.is_(None)], day=day)
    return [(row.work_day, row.name, row.finished, row.runs - row.finished, row.workers,
             row.planned, row.actual, row.defects, _defect_rate(row)) for row in db.session.execute(query)]


def _analytics_download(filters, jobs, rows):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.utils import get_column_letter
    from issue_export import HEADING, NAVY

    book = Workbook(write_only=True)
    stats = book.create_sheet("品項統計")
    criteria = book.create_sheet("查詢條件")

    def cell(sheet, value, *, heading=False, number_format=None):
        result = WriteOnlyCell(sheet, value=value)
        if isinstance(value, str):
            # Keep exact item labels, including strings Excel treats as formulas or errors.
            result.data_type = "s"
        if heading:
            result.font, result.fill = HEADING, NAVY
        if number_format:
            result.number_format = number_format
        return result

    def quantity(value):
        if value is None:
            return None
        return cell(stats, value, number_format="#,##0" if value == value.to_integral_value() else "#,##0.0##")

    stats.freeze_panes = "B2"
    for i, width in enumerate((40, 14, 14, 16, 20, 20, 20, 14), 1):
        stats.column_dimensions[get_column_letter(i)].width = width
    stats.append([cell(stats, label, heading=True) for label in DAILY_HEADERS[1:]])
    runs = finished = item_count = 0
    for row in rows:
        stats.append([cell(stats, row.name), row.finished, row.runs - row.finished, row.workers,
                      quantity(row.planned), quantity(row.actual), quantity(row.defects),
                      cell(stats, _defect_rate(row), number_format="0.00%")])
        runs += row.runs
        finished += row.finished
        item_count += 1
    stats.auto_filter.ref = f"A1:H{item_count + 1}"

    criteria.column_dimensions["A"].width = 22
    criteria.column_dimensions["B"].width = 86
    criteria.append([cell(criteria, label, heading=True) for label in ("查詢條件", "內容")])
    for key, label in (("date_from", "上工日期起"), ("date_to", "上工日期迄")):
        criteria.append([label, cell(criteria, date.fromisoformat(filters[key]), number_format="yyyy-mm-dd")])
    criteria.append(["品項", cell(criteria, jobs[0].name if filters.get("job_id") else "全部品項")])
    criteria.append(["匯出時間", cell(criteria, datetime.now(TAIPEI).replace(tzinfo=None), number_format="yyyy-mm-dd hh:mm:ss")])
    criteria.append(["報工筆數", runs])
    criteria.append(["已完工筆數", finished])
    criteria.append(["進行中筆數", runs - finished])
    criteria.append(["日期歸屬", "所有作業歸入上工日，包含跨日作業。"])
    criteria.append(["數量統計", "投入人次與生產數量包含進行中的作業。實際投入量與不良數量僅計入已完工作業。"])
    criteria.append(["不良率", "各品項的不良總量除以實際投入總量。實際投入總量為零或尚未下工時留白。"])
    criteria.append(["資料範圍", "沿用查詢時的報工編號上限，採用匯出時最新更正資料，排除已刪除紀錄。"])
    criteria.append(["報工編號上限", filters["through_id"]])

    output = SpooledTemporaryFile(max_size=2 * 1024 * 1024, mode="w+b")
    try:
        book.save(output)
        output.seek(0)
        filename = f"製造報工分析_{filters['date_from']}_{filters['date_to']}.xlsx"
        response = send_file(output, download_name=filename, as_attachment=True, conditional=False,
                             mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        response.call_on_close(output.close)
        return response
    except BaseException:
        output.close()
        raise
    finally:
        book.close()


def register_reports(bp):
    @bp.get("/history")
    def history():
        filters, conditions, jobs = _report_selection()
        query = select(ProductionRun).where(*conditions).options(
            joinedload(ProductionRun.job), joinedload(ProductionRun.user)
        ).order_by(ProductionRun.started_at.desc(), ProductionRun.id.desc())
        page = db.paginate(query, page=_positive_id(request.args.get("page", "1")), per_page=50)
        return render_template("production/history.html", title="報工查詢", jobs=jobs,
                               filters=filters, page=page, manager=can_manage_reports(g.user))

    @bp.get("/analytics")
    @bp.get("/analytics/export.xlsx", endpoint="export_analytics")
    def analytics():
        if not can_manage_reports(g.user):
            abort(403, description="僅限系統管理員查看製造報工分析。")
        export = request.endpoint == "production.export_analytics"
        filters, conditions, jobs = _report_selection(show_choices=not export)
        query = _analytics_query(conditions)
        if export:
            with db.session.execute(query.execution_options(yield_per=256)) as rows:
                return _analytics_download(filters, jobs, rows)
        report = db.session.execute(query).all()
        return render_template("production/analytics.html", title="管理分析報表", jobs=jobs,
                               filters=filters, report=report, through_id=filters["through_id"],
                               runs=sum(row.runs for row in report), finished=sum(row.finished for row in report))
