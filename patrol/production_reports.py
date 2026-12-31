"""Production reporting uses the Taiwan date on which each run started."""
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from tempfile import SpooledTemporaryFile

from flask import abort, g, render_template, request, send_file
from sqlalchemy import func, select
from sqlalchemy.orm import joinedload

from models import TAIPEI, db
from production_models import KIND_LABELS, KIND_OPTIONS, ProductionJob, ProductionRun


# Keep the first ten columns stable for existing spreadsheets.
DAILY_HEADERS = ("日期", "品項", "已完工", "進行中", "投入人次", "生產數量", "實際投入量", "不良數量", "不良率", "工時",
                 "種類", "損耗率")
SEMI_HEADERS = ("日期", "原料品項", "已完工", "進行中", "投入數量(KG)", "不良數量(KG)", "實際投入量(KG)", "原料良率",
                "產出品名", "產出數量", "單位", "投入人數", "工時", "舊版生產數量", "舊版實際投入量", "舊版不良數量",
                "舊版不良率", "舊版損耗率")
HEADER_NOTES = {
    "種類": "種類(Loại)\n製成品(Thành phẩm)\n半成品(Bán thành phẩm)",
    "損耗率": "損耗率(Tỷ lệ hao hụt)\n製成品留白。\nĐể trống đối với thành phẩm.",
    "舊版損耗率": "損耗率(Tỷ lệ hao hụt)\n僅供舊版半成品紀錄。\nChỉ áp dụng cho bản ghi bán thành phẩm cũ.",
    "原料良率": "原料良率(Tỷ lệ nguyên liệu đạt)\n實際投入量 ÷ 投入數量。\nKhối lượng thực tế ÷ Khối lượng đầu vào.",
}


def can_manage_reports(user):
    return bool(user and user.role == "admin")


def _positive_id(raw):
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 10 or not 0 < int(raw) <= 2147483647:
        abort(400, description="查詢編號無效。")
    return int(raw)


def _report_selection(*, show_choices=True, tabbed=False):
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
    # A single item can have runs of both kinds after its settings change.
    kind = request.args.get("kind")
    if len(request.args.getlist("kind")) > 1 or (kind and kind not in KIND_LABELS):
        abort(400, description="請選擇有效的品項種類。")
    if kind:
        filters["kind"] = kind
        # The management tabs and both Excel sheets share a single ID cutoff.
        if not tabbed:
            conditions.append(ProductionRun.kind == kind)
    jobs_query = select(ProductionJob.id, ProductionJob.name)
    job_runs = select(ProductionRun.id).where(ProductionRun.job_id == ProductionJob.id)
    if can_manage_reports(g.user):
        # Keep a retired QR selectable for history, including the return link
        # after the administrator deletes its last run.
        jobs_query = jobs_query.where(ProductionJob.deleted_at.is_(None) | job_runs.exists())
    else:
        conditions.append(ProductionRun.user_id == g.user.id)
        jobs_query = jobs_query.where(job_runs.where(ProductionRun.user_id == g.user.id,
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


def _report_page(query, *, total=None):
    number = _positive_id(request.args.get("page", "1"))
    bounded = "through_id" in request.args
    page = db.paginate(query, page=number, per_page=50, count=total is None, error_out=not bounded)
    if total is not None:
        page.total = total
    # A correction or deletion can empty the last page since a pager link
    # was generated. Keep the same filter and ID cutoff on the way back.
    if bounded and number > 1 and not page.items:
        last = db.paginate(query, page=max(1, page.pages), per_page=50, count=False, error_out=False)
        last.total = page.total
        return last
    return page


def _analytics_query(conditions):
    return (select(ProductionRun).options(joinedload(ProductionRun.job)).where(*conditions)
            .order_by(ProductionRun.started_at, ProductionRun.id))


def _work_seconds(run):
    if run.ended_at is None:
        return None
    elapsed = run.ended_at - run.started_at
    return elapsed.days * 86400 + elapsed.seconds + (elapsed.microseconds >= 500000)


def work_duration(run):
    seconds = _work_seconds(run)
    if seconds is None:
        return "—"
    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{hours}:{minutes:02d}:{seconds:02d}"


def defect_rate(run):
    return run.defect_quantity / run.actual_quantity if run.actual_quantity else None


def _percent_label(ratio):
    """Round ties like the spreadsheet's 0.00% display without rounding the exported value."""
    if ratio is None:
        return "—"
    return f"{ratio.quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP):.2%}"


def loss_ratio(run):
    """Convert the entered percentage points to a fraction only for applicable runs."""
    if run.kind != "semi" or run.ended_at is None or run.loss_rate is None:
        return None
    return run.loss_rate / 100


def _run_columns(run):
    day = run.started_at.replace(tzinfo=timezone.utc).astimezone(TAIPEI).date()
    finished = run.ended_at is not None
    return day, run.job.name, int(finished), int(not finished)


def _duration_days(run):
    seconds = _work_seconds(run)
    return seconds / 86400 if seconds is not None else None


def _analytics_row(run):
    return (*_run_columns(run), run.workers, run.planned_quantity, run.actual_quantity, run.defect_quantity,
            defect_rate(run), _duration_days(run), run.kind_label, loss_ratio(run))


def _semi_row(run):
    # Pre-conversion quantities have no recorded unit. Never relabel them as KG.
    if run.is_material:
        material = (run.planned_quantity, run.defect_quantity, run.net_kg, run.yield_ratio,
                    run.output_name, run.output_quantity, run.output_unit)
        legacy = (None,) * 5
    else:
        material = (None,) * 7
        legacy = (run.planned_quantity, run.actual_quantity, run.defect_quantity, defect_rate(run), loss_ratio(run))
    return (*_run_columns(run), *material, run.workers, _duration_days(run), *legacy)


def _semi_export_rows(run):
    """One numeric line per output. Only the first owns batch counts, weights and time."""
    first = _semi_row(run)
    yield first
    if run.additional_outputs:
        for line in run.output_lines[1:]:
            yield (*first[:2], *(None,) * 6, line["name"], line["quantity"], line["unit"],
                   line["workers"], *(None,) * 6)


def split_analytics_rows():
    """Read both cloud tabs from the same statement, preserving duplicate runs in start order."""
    query = _analytics_query([ProductionRun.deleted_at.is_(None)]).execution_options(yield_per=256)
    finished, semi = [], []
    with db.session.scalars(query) as runs:
        for run in runs:
            if run.kind == "semi":
                semi.extend(_semi_export_rows(run))
            else:
                finished.append(_analytics_row(run))
    return finished, semi


def daily_analytics_rows():
    """Legacy single-table format, restricted to the original workflow."""
    query = _analytics_query([ProductionRun.deleted_at.is_(None), ProductionRun.output_options.is_(None)])
    query = query.execution_options(yield_per=256)
    with db.session.scalars(query) as runs:
        return [_analytics_row(run) for run in runs]


def _analytics_download(filters, jobs, rows):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.comments import Comment
    from openpyxl.utils import get_column_letter
    from issue_export import HEADING, NAVY

    book = Workbook(write_only=True)
    sheets = {kind: book.create_sheet(label) for kind, label in KIND_LABELS.items()}
    criteria = book.create_sheet("查詢條件")
    book.active = sheets[filters["kind"]]

    def cell(sheet, value, *, heading=False, number_format=None):
        result = WriteOnlyCell(sheet, value=value)
        if isinstance(value, str):
            # Keep exact item labels, including strings Excel treats as formulas or errors.
            result.data_type = "s"
        if heading:
            result.font, result.fill = HEADING, NAVY
            if value in HEADER_NOTES:
                result.comment = Comment(HEADER_NOTES[value], "製造報工", width=250, height=95)
        if number_format:
            result.number_format = number_format
        return result

    def data_cell(sheet, label, value):
        if label == "日期":
            fmt = "yyyy-mm-dd"
        elif label == "工時":
            fmt = "[h]:mm:ss"
        elif label.endswith("率"):
            fmt = "0.00%"
        elif isinstance(value, Decimal):
            fmt = "#,##0" if value == value.to_integral_value() else "#,##0.0##"
        else:
            fmt = None
        return cell(sheet, value, number_format=fmt)

    headers = {"finished": DAILY_HEADERS, "semi": SEMI_HEADERS}
    widths = {"finished": (14, 40, 14, 14, 16, 20, 20, 20, 14, 16, 14, 14),
              "semi": (14, 40, 14, 14, 20, 20, 22, 16, 40, 18, 12, 16, 16, 20, 22, 20, 16, 16)}
    counts = dict.fromkeys(sheets, 0)
    row_counts = dict.fromkeys(sheets, 0)
    for kind, sheet in sheets.items():
        sheet.freeze_panes = "C2"
        for i, width in enumerate(widths[kind], 1):
            sheet.column_dimensions[get_column_letter(i)].width = width
        sheet.append([cell(sheet, label, heading=True) for label in headers[kind]])
    runs = finished = 0
    for run in rows:
        sheet = sheets[run.kind]
        lines = _semi_export_rows(run) if run.kind == "semi" else (_analytics_row(run),)
        for values in lines:
            sheet.append([data_cell(sheet, label, value) for label, value in zip(headers[run.kind], values, strict=True)])
            row_counts[run.kind] += 1
        counts[run.kind] += 1
        runs += 1
        finished += int(run.ended_at is not None)
    for kind, sheet in sheets.items():
        sheet.auto_filter.ref = f"A1:{get_column_letter(len(headers[kind]))}{row_counts[kind] + 1}"

    criteria.column_dimensions["A"].width = 22
    criteria.column_dimensions["B"].width = 86
    criteria.append([cell(criteria, label, heading=True) for label in ("查詢條件", "內容")])
    for key, label in (("date_from", "上工日期起"), ("date_to", "上工日期迄")):
        criteria.append([label, cell(criteria, date.fromisoformat(filters[key]), number_format="yyyy-mm-dd")])
    criteria.append(["品項", cell(criteria, jobs[0].name if filters.get("job_id") else "全部品項")])
    criteria.append(["種類", "全部種類"])
    criteria.append(["匯出時間", cell(criteria, datetime.now(TAIPEI).replace(tzinfo=None), number_format="yyyy-mm-dd hh:mm:ss")])
    criteria.append(["報工筆數", runs])
    criteria.append(["已完工筆數", finished])
    criteria.append(["進行中筆數", runs - finished])
    for kind, count in counts.items():
        criteria.append([KIND_LABELS[kind] + "筆數", count])
    criteria.append(["日期歸屬", "所有作業歸入上工日，包含跨日作業。"])
    criteria.append(["製成品與舊版半成品", "上工記錄生產數量與投入人數，下工記錄實際投入量與不良數量。"])
    criteria.append(["不良率", "製成品與舊版半成品的不良數量除以實際投入量。實際投入量為零或尚未下工時留白。"])
    criteria.append(["舊版損耗率", "僅保留舊版半成品下工時填寫的百分比。"])
    criteria.append(["半成品", "每種產出各列數量、單位和投入人數。同一筆報工的完工筆數、原料重量、良率和工時只列於第一列。"])
    criteria.append(["原料良率", "實際投入量（KG）除以投入數量（KG）。舊版紀錄留白。"])
    criteria.append(["工時", "每筆報工從上工到實際下工的經過時間，以秒為單位四捨五入。進行中的紀錄留白。"])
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
        return_filters = filters.copy()
        if "run_id" in request.args:
            filters["run_id"] = _positive_id(request.args["run_id"])
            conditions.append(ProductionRun.id == filters["run_id"])
        query = select(ProductionRun).where(*conditions).options(
            joinedload(ProductionRun.job), joinedload(ProductionRun.user)
        ).order_by(ProductionRun.started_at.desc(), ProductionRun.id.desc())
        page = _report_page(query)
        return render_template("production/history.html", title="報工查詢", jobs=jobs,
                               filters=filters, page=page, manager=can_manage_reports(g.user),
                               return_filters=dict(return_filters, page=page.page), percent_label=_percent_label,
                               kind_options=KIND_OPTIONS, loss_ratio=loss_ratio)

    @bp.get("/analytics")
    @bp.get("/analytics/export.xlsx", endpoint="export_analytics")
    def analytics():
        if not can_manage_reports(g.user):
            abort(403, description="僅限系統管理員查看製造報工分析。")
        export = request.endpoint == "production.export_analytics"
        filters, conditions, jobs = _report_selection(show_choices=not export, tabbed=True)
        kind = filters.setdefault("kind", "finished")
        if export:
            query = _analytics_query(conditions)
            with db.session.scalars(query.execution_options(yield_per=256)) as rows:
                return _analytics_download(filters, jobs, rows)
        conditions.append(ProductionRun.kind == kind)
        query = _analytics_query(conditions)
        runs, finished = db.session.execute(select(func.count(ProductionRun.id), func.count(ProductionRun.ended_at))
                                            .where(*conditions)).one()
        page = _report_page(query, total=runs)
        return render_template("production/analytics.html", title="管理分析報表", jobs=jobs,
                               filters=filters, report=page.items, page=page, through_id=filters["through_id"],
                               runs=runs, finished=finished, work_duration=work_duration, defect_rate=defect_rate,
                               kind_options=KIND_OPTIONS, loss_ratio=loss_ratio, percent_label=_percent_label)
