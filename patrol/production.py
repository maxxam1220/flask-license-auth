"""Start and finish a manufacturing run by scanning its stable job QR code."""
from datetime import datetime, time, timezone
from decimal import Decimal
import re
from urllib.parse import quote

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy import func, literal, or_, select, update
from sqlalchemy.orm import joinedload

from models import TAIPEI, db, utcnow
from production_maintenance import register_maintenance
from production_materials import (INPUT_FIELDS, OUTPUT_FIELDS, material_input, material_label,
                                  material_output, options_revision, reject_fields)
from production_messages import bilingual_message
from production_models import KIND_OPTIONS, ProductionJob, ProductionRun
from production_qr import register_qrs
from production_reports import _percent_label, register_reports
from production_sheet_sync import notify_sheet_sync
from production_versions import bump_employee_revision, employee_revision, run_revision


bp = Blueprint("production", __name__, url_prefix="/production")
bp.add_app_template_filter(run_revision, "production_run_revision")
bp.add_app_template_filter(material_label, "material_label")
bp.add_app_template_filter(_percent_label, "production_percent")
MAX_QUANTITY = Decimal("999999999999.999")
LOSS_PATTERN = r"(?:[0-9]{1,2}(?:\.[0-9]{1,2})?|100(?:\.0{1,2})?)"
LOSS_ERROR = "損耗率請填 0 到 100 的數字，最多兩位小數，不含 %。"
QUANTITY_LABELS_VI = {
    "planned_quantity": "Số lượng sản xuất",
    "actual_quantity": "Số lượng đầu vào thực tế",
    "defect_quantity": "Số lượng lỗi",
    "input_kg": "Khối lượng đầu vào (KG)",
    "defect_kg": "Khối lượng lỗi (KG)",
}


@bp.context_processor
def shop_floor_messages():
    # The shared flash and error templates use t(). Leave patrol and analytics alone.
    if request.endpoint in {"production.analytics", "production.export_analytics"}:
        return {}
    return {"t": bilingual_message, "kind_options": KIND_OPTIONS,
            "loss_pattern": LOSS_PATTERN, "loss_error": LOSS_ERROR}


@bp.before_request
def require_user():
    if not g.get("user"):
        return redirect(url_for("production_login", next=request.full_path.rstrip("?")))


@bp.app_template_filter("production_quantity")
def format_quantity(value):
    if value is None:
        return "—"
    number = format(Decimal(value), "f")
    return number.rstrip("0").rstrip(".") if "." in number else number


def open_runs(user_id):
    return (select(ProductionRun).options(joinedload(ProductionRun.job))
            .where(ProductionRun.user_id == user_id, ProductionRun.ended_at.is_(None),
                   ProductionRun.deleted_at.is_(None))
            .order_by(ProductionRun.started_at, ProductionRun.id))


def taipei_midnight_utc(instant):
    local_now = instant.replace(tzinfo=timezone.utc).astimezone(TAIPEI)
    midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight.astimezone(timezone.utc).replace(tzinfo=None)


@bp.get("/")
def home():
    midnight = taipei_midnight_utc(utcnow())
    runs = db.session.scalars(open_runs(g.user.id)).all()
    overdue = runs[0] if runs and runs[0].started_at < midnight else None
    jobs = [] if overdue else db.session.scalars(
        select(ProductionJob).where(ProductionJob.deleted_at.is_(None))
        .order_by(ProductionJob.name, ProductionJob.id)).all()
    return render_template("production/home.html", runs=runs, jobs=jobs, overdue=overdue, midnight=midnight,
                           more_overdue=len(runs) > 1 and runs[1].started_at < midnight)


def read_quantity(field, label, *, positive=False):
    raw = request.form.get(field, "").strip()
    if (len(request.form.getlist(field)) != 1 or len(raw) > 32
            or not re.fullmatch(r"(?:[0-9]+(?:\.[0-9]{0,3})?|\.[0-9]{1,3})", raw)):
        raise ValueError(f"{label}請填寫數字，最多可填到小數點後三位。"
                         f"({QUANTITY_LABELS_VI[field]} phải là số có tối đa 3 chữ số thập phân.)")
    quantity = Decimal(raw)
    if quantity > MAX_QUANTITY or (positive and quantity == 0):
        minimum = "0.001" if positive else "0"
        raise ValueError(f"{label}須介於 {minimum} 與 {MAX_QUANTITY} 之間。"
                         f"({QUANTITY_LABELS_VI[field]} phải từ {minimum} đến {MAX_QUANTITY}.)")
    return quantity


def read_loss_rate(kind):
    # The form and DB use percentage points. Only exports convert to a ratio.
    fields = request.form.getlist("loss_rate")
    if kind != "semi":
        if fields:
            raise ValueError("只有半成品下工時可填損耗率。")
        return None
    if len(fields) != 1 or not re.fullmatch(LOSS_PATTERN, fields[0]):
        raise ValueError(LOSS_ERROR)
    return Decimal(fields[0])


def start_revision(employee_id, midnight, item=None):
    # Two first-time scans can both have expected_run=0. Identify the actual
    # selection the worker saw, even if its shared name changes in another tab.
    revision = f"v3/{midnight.date()}/{employee_id}/{employee_revision(employee_id)}"
    if item is None:
        return revision
    suffix = "/" + options_revision(item.id, item.output_options) if item.output_options else ""
    return f"{revision}/{item.id}/{item.kind}/{quote(item.name, safe='')}{suffix}"


def read_workers(field="workers"):
    raw_workers = request.form.get(field, "").strip()
    if (len(request.form.getlist(field)) != 1 or not re.fullmatch(r"[0-9]{1,10}", raw_workers)
            or not 1 <= int(raw_workers) <= 2147483647):
        raise ValueError("投入人數請填寫大於零的整數。")
    return int(raw_workers)


def start_run(job, employee_id, latest_id, instant, midnight):
    if "loss_rate" in request.form:
        raise ValueError("只有半成品下工時可填損耗率。")
    reject_fields(OUTPUT_FIELDS)
    if job.output_options:
        reject_fields({"workers"})
        values = material_input()
        planned, defect = values["planned_quantity"], values["defect_quantity"]
        workers = None
    else:
        reject_fields(INPUT_FIELDS)
        planned = read_quantity("planned_quantity", "生產數量", positive=True)
        workers, defect = read_workers(), None

    # Check the form's predecessor in the insertion statement itself. A delayed
    # retry of yesterday's form cannot start another run after today's finish.
    scope = (ProductionRun.user_id == employee_id, ProductionRun.job_id == job.id, ProductionRun.deleted_at.is_(None))
    previous = select(func.coalesce(func.max(ProductionRun.id), 0)).where(*scope).scalar_subquery()
    unfinished = select(ProductionRun.id).where(
        ProductionRun.user_id == employee_id, ProductionRun.ended_at.is_(None), ProductionRun.deleted_at.is_(None),
        or_(ProductionRun.job_id == job.id, ProductionRun.started_at < midnight)).exists()
    # Snapshot the item's kind in the same statement, rejecting a concurrent reclassification.
    source = select(ProductionJob.id, literal(employee_id), literal(planned, ProductionRun.planned_quantity.type),
                    literal(workers, ProductionRun.workers.type), literal(instant), ProductionJob.kind,
                    ProductionJob.output_options, literal(defect, ProductionRun.defect_quantity.type)).where(
        ProductionJob.id == job.id, ProductionJob.kind == job.kind, ProductionJob.name == job.name,
        ProductionJob.deleted_at.is_(None), previous == latest_id, ~unfinished)
    inserted_id = db.session.scalar(db.insert(ProductionRun).from_select(
        ["job_id", "user_id", "planned_quantity", "workers", "started_at", "kind",
         "output_options", "defect_quantity"], source
    ).returning(ProductionRun.id))
    return inserted_id is not None


def actual_finish_time(run, instant, overdue):
    if not overdue:
        if instant < run.started_at:
            raise ValueError("下工時間不可早於上工時間。")
        return instant
    values = request.form.getlist("actual_end_time")
    if len(values) != 1 or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9])?", values[0]):
        raise ValueError("請填寫原上工日的實際下工時間，格式為 HH:mm 或 HH:mm:ss。")
    raw = values[0]
    local_start = run.started_at.replace(tzinfo=timezone.utc).astimezone(TAIPEI)
    ended = datetime.combine(local_start.date(), time.fromisoformat(raw), tzinfo=TAIPEI)
    ended = ended.astimezone(timezone.utc).replace(tzinfo=None)
    # A minute-only entry has no seconds. At the starting minute, keep the
    # exact start timestamp so a valid zero-minute job never gets negative time.
    earliest = run.started_at.replace(microsecond=0) if len(raw) == 8 else run.started_at.replace(second=0, microsecond=0)
    if ended < earliest:
        raise ValueError("實際下工時間不可早於原上工時間。")
    return max(ended, run.started_at)


def finish_run(run, instant, overdue):
    reject_fields(INPUT_FIELDS)
    if run.is_material:
        values = material_output(run.output_options)
    else:
        reject_fields(OUTPUT_FIELDS)
        actual = read_quantity("actual_quantity", "實際投入量")
        defect = read_quantity("defect_quantity", "不良數量")
        if defect > actual:
            raise ValueError("不良數量不可超過實際投入量。")
        values = dict(actual_quantity=actual, defect_quantity=defect, loss_rate=read_loss_rate(run.kind))
    ended = actual_finish_time(run, instant, overdue)
    finished = db.session.execute(update(ProductionRun).where(
        ProductionRun.id == run.id, ProductionRun.user_id == run.user_id, ProductionRun.job_id == run.job_id,
        ProductionRun.version == run.version, ProductionRun.deleted_at.is_(None), ProductionRun.ended_at.is_(None)
    ).values(**values, ended_at=ended, finished_recorded_at=instant, version=ProductionRun.version + 1))
    return finished.rowcount == 1


@bp.route("/j/<token>", methods=["GET", "POST"])
def job(token):
    employee = current_app.extensions["production_lock_user"]() if request.method == "POST" else g.user
    query = select(ProductionJob).where(ProductionJob.token == token)
    if request.method == "POST":
        query = query.with_for_update(read=True).execution_options(populate_existing=True)
    item = db.first_or_404(query)
    instant = utcnow()
    midnight = taipei_midnight_utc(instant)
    pending = db.session.scalars(open_runs(employee.id)).all()
    overdue = pending[0] if pending and pending[0].started_at < midnight else None
    more_overdue = len(pending) > 1 and pending[1].started_at < midnight
    if overdue:
        if request.method == "GET":
            return render_template("production/job.html", item=overdue.job, run=overdue, expected_id=overdue.id,
                                   scanned_item=item if item.id != overdue.job_id else None,
                                   more_overdue=more_overdue, midnight=midnight)
        if (item.id != overdue.job_id or request.form.get("action") != "finish"
                or request.form.get("expected_run") != str(overdue.id)):
            flash("請先完成最早一筆跨日報工的下工資料。", "warning")
            return redirect(url_for(".job", token=overdue.job.token), code=303)
    current = next((row for row in pending if row.job_id == item.id), None)
    if item.deleted_at and not current:
        flash("品項已刪除，無法上工。(Mặt hàng đã bị xóa, không thể bắt đầu.)", "warning")
        return redirect(url_for(".home"), code=303)
    expected_id = current.id if current else db.session.scalar(select(func.coalesce(func.max(ProductionRun.id), 0)).where(
        ProductionRun.user_id == employee.id, ProductionRun.job_id == item.id, ProductionRun.deleted_at.is_(None)))
    revision = None if current else start_revision(employee.id, midnight, item)
    error = None
    if request.method == "POST":
        action = request.form.get("action")
        changed = False
        try:
            if request.form.getlist("action") == [action] and request.form.getlist("expected_run") == [str(expected_id)]:
                if action == "start" and current is None:
                    if request.form.getlist("start_revision") != [revision]:
                        flash("報工狀態已更新，請重新掃描品項 QR Code 上工。", "warning")
                        return redirect(url_for(".home"), code=303)
                    changed = start_run(item, employee.id, expected_id, instant, midnight)
                elif action == "finish" and current and request.form.getlist("finish_revision") == [run_revision(current)]:
                    changed = finish_run(current, instant, overdue is not None)
        except ValueError as exc:
            error = str(exc)
        else:
            if changed:
                message = f"{item.name} 已{'上工' if action == 'start' else '下工'}。"
                vi = "Đã bắt đầu." if action == "start" else "Đã kết thúc."
                if overdue:
                    bump_employee_revision(employee.id)
                    message += ("還有跨日報工尚未下工，請接著補下工。" if more_overdue else "請重新掃描品項 QR Code 上工。")
                    vi += (" Hãy tiếp tục bổ sung giờ kết thúc cho các lần báo công trước."
                           if more_overdue else " Hãy quét lại mã QR mặt hàng để bắt đầu.")
                db.session.commit()
                notify_sheet_sync()
                flash(f"{message}({vi})", "success")
                return redirect(url_for(".home"), code=303)
            db.session.rollback()
            flash("這張表單的報工狀態已更新，請確認目前紀錄。", "warning")
            return redirect(url_for(".job", token=token), code=303)
    return render_template("production/job.html", item=item, run=current, expected_id=expected_id,
                           start_revision=revision, more_overdue=more_overdue,
                           today_runs=[] if overdue else [row for row in pending if row.job_id != item.id],
                           midnight=midnight, error=error), 422 if error else 200


register_qrs(bp)
register_reports(bp)
register_maintenance(bp)
