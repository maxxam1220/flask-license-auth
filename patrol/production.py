"""Start and finish a manufacturing run by scanning its stable job QR code."""
from datetime import timezone
from decimal import Decimal
import re

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy import func, literal, select, update
from sqlalchemy.orm import joinedload

from models import TAIPEI, db, utcnow
from production_models import ProductionJob, ProductionRun
from production_qr import register_qrs
from production_reports import register_reports


bp = Blueprint("production", __name__, url_prefix="/production")
MAX_QUANTITY = Decimal("999999999999.999")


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
            .where(ProductionRun.user_id == user_id, ProductionRun.ended_at.is_(None))
            .order_by(ProductionRun.started_at, ProductionRun.id))


def taipei_midnight_utc():
    local_now = utcnow().replace(tzinfo=timezone.utc).astimezone(TAIPEI)
    midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight.astimezone(timezone.utc).replace(tzinfo=None)


@bp.get("/")
def home():
    runs = db.session.scalars(open_runs(g.user.id)).all()
    jobs = db.session.scalars(select(ProductionJob).order_by(ProductionJob.name, ProductionJob.id)).all()
    return render_template("production/home.html", runs=runs, jobs=jobs, midnight=taipei_midnight_utc())


def read_quantity(field, label, *, positive=False):
    raw = request.form.get(field, "").strip()
    if len(raw) > 32 or not re.fullmatch(r"(?:[0-9]+(?:\.[0-9]{0,3})?|\.[0-9]{1,3})", raw):
        raise ValueError(f"{label}請填寫數字，最多可填到小數點後三位。")
    quantity = Decimal(raw)
    if quantity > MAX_QUANTITY or (positive and quantity == 0):
        minimum = "0.001" if positive else "0"
        raise ValueError(f"{label}須介於 {minimum} 與 {MAX_QUANTITY} 之間。")
    return quantity


def start_run(job, employee_id, latest_id):
    planned = read_quantity("planned_quantity", "生產數量", positive=True)
    raw_workers = request.form.get("workers", "").strip()
    if not re.fullmatch(r"[0-9]{1,10}", raw_workers) or not 1 <= int(raw_workers) <= 2147483647:
        raise ValueError("投入人數請填寫大於零的整數。")

    # Check the form's predecessor in the insertion statement itself. A delayed
    # retry of yesterday's form cannot start another run after today's finish.
    scope = (ProductionRun.user_id == employee_id, ProductionRun.job_id == job.id)
    previous = select(func.coalesce(func.max(ProductionRun.id), 0)).where(*scope).scalar_subquery()
    unfinished = select(ProductionRun.id).where(*scope, ProductionRun.ended_at.is_(None)).exists()
    source = select(literal(job.id), literal(employee_id), literal(planned, ProductionRun.planned_quantity.type),
                    literal(int(raw_workers)), literal(utcnow())).where(previous == latest_id, ~unfinished)
    inserted_id = db.session.scalar(db.insert(ProductionRun).from_select(
        ["job_id", "user_id", "planned_quantity", "workers", "started_at"], source
    ).returning(ProductionRun.id))
    return inserted_id is not None


def finish_run(job, employee_id, run_id):
    actual = read_quantity("actual_quantity", "實際投入量")
    defect = read_quantity("defect_quantity", "不良數量")
    if defect > actual:
        raise ValueError("不良數量不可超過實際投入量。")
    finished = db.session.execute(update(ProductionRun).where(
        ProductionRun.id == run_id, ProductionRun.job_id == job.id,
        ProductionRun.user_id == employee_id, ProductionRun.ended_at.is_(None)
    ).values(actual_quantity=actual, defect_quantity=defect, ended_at=utcnow()))
    return finished.rowcount == 1


@bp.route("/j/<token>", methods=["GET", "POST"])
def job(token):
    item = db.first_or_404(select(ProductionJob).where(ProductionJob.token == token))
    employee = current_app.extensions["production_lock_user"]() if request.method == "POST" else g.user
    latest = db.session.scalar(select(ProductionRun).where(
        ProductionRun.user_id == employee.id, ProductionRun.job_id == item.id
    ).order_by(ProductionRun.id.desc()).limit(1))
    current = latest if latest and latest.ended_at is None else None
    expected_id = latest.id if latest else 0
    error = None
    if request.method == "POST":
        action = request.form.get("action")
        changed = False
        try:
            if request.form.get("expected_run") == str(expected_id):
                if action == "start" and current is None:
                    changed = start_run(item, employee.id, expected_id)
                elif action == "finish" and current:
                    changed = finish_run(item, employee.id, current.id)
        except ValueError as exc:
            error = str(exc)
        else:
            if changed:
                db.session.commit()
                flash(f"{item.name} 已{'上工' if action == 'start' else '下工'}。", "success")
                return redirect(url_for(".home"), code=303)
            db.session.rollback()
            flash("這張表單的報工狀態已更新，請確認目前紀錄。", "warning")
            return redirect(url_for(".job", token=token), code=303)
    others = db.session.scalars(open_runs(employee.id).where(ProductionRun.job_id != item.id)).all()
    midnight = taipei_midnight_utc()
    return render_template("production/job.html", item=item, run=current, expected_id=expected_id,
                           overdue_runs=[row for row in others if row.started_at < midnight],
                           today_runs=[row for row in others if row.started_at >= midnight],
                           midnight=midnight, error=error), 422 if error else 200


register_qrs(bp)
register_reports(bp)
