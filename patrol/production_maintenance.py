"""Correct personal production runs and retain an audit trail for administrative deletion."""
from datetime import datetime, timezone
import json
import re

from flask import abort, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError
from werkzeug.exceptions import BadRequest

from models import AuditLog, TAIPEI, db, utcnow
from production_materials import (INPUT_FIELDS, OUTPUT_FIELDS, material_input, material_output,
                                  options_revision, reject_fields)
from production_models import ProductionJob, ProductionRun
from production_reports import _positive_id, _report_selection
from production_sheet_sync import notify_sheet_sync
from production_versions import bump_employee_revision, run_revision


def local_datetime(value):
    return value.replace(tzinfo=timezone.utc).astimezone(TAIPEI)


def report_url(run):
    # Revalidate the history filters against the current user, including after
    # a change of item. Never redirect to a supplied URL or replay a deletion.
    if all(key in request.args for key in ("date_from", "date_to", "through_id")):
        try:
            filters, _, _ = _report_selection(show_choices=False)
            page = _positive_id(request.args.get("page", "1"))
            return url_for(".history", **filters, page=page, _anchor="report-results")
        except BadRequest:
            # A worker may no longer have a single record under the old item.
            pass
    day = local_datetime(run.started_at).date().isoformat()
    return url_for(".history", date_from=day, date_to=day)


def submitted_time(field, label, original):
    raw = request.form.get(field, "")
    if (len(request.form.getlist(field)) != 1
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?", raw)):
        raise ValueError(f"請輸入有效的{label}。")
    try:
        local = datetime.fromisoformat(raw).replace(tzinfo=TAIPEI)
        value = local.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        raise ValueError(f"請輸入有效的{label}。") from None
    # A browser may omit seconds in a minute-only value. Keep the stored
    # seconds and microseconds when the submitted precision matches.
    displayed = original.replace(second=0, microsecond=0) if len(raw) == 16 else original.replace(microsecond=0)
    return original if value == displayed else value


def editable_values(run):
    from production import read_loss_rate, read_quantity, read_workers

    if any(key in request.form for key in ("user_id", "status", "deleted_at", "finished_recorded_at")):
        raise ValueError("編輯報工時無法變更人員或報工狀態。")
    raw_job = request.form.get("job_id", "")
    if (len(request.form.getlist("job_id")) != 1 or not re.fullmatch(r"[0-9]{1,10}", raw_job)
            or not 1 <= int(raw_job) <= 2147483647):
        raise ValueError("請從清單選擇品項。")
    # Correcting the selected item uses its kind. Ordinary corrections retain the historical kind.
    job_id = int(raw_job)
    source = run if job_id == run.job_id else db.session.scalar(
        select(ProductionJob).where(ProductionJob.id == job_id, ProductionJob.deleted_at.is_(None))
        .with_for_update(read=True).execution_options(populate_existing=True))
    if not source or bool(source.output_options) != run.is_material:
        raise ValueError("請從清單選擇品項。")
    kind = source.kind
    if len(request.form.getlist("expected_kind")) > 1 or request.form.get("expected_kind", run.kind) != kind:
        raise ValueError("品項種類已變更，請確認種類及下工資料後再儲存。")
    values = dict(job_id=job_id, kind=kind, started_at=submitted_time("started_at", "上工時間", run.started_at))
    if run.is_material:
        if request.form.getlist("expected_options") != [options_revision(job_id, source.output_options)]:
            raise ValueError("產出選項已變更，請重新確認。(Tùy chọn đầu ra đã thay đổi. Hãy kiểm tra lại.)")
        values.update(material_input(), output_options=source.output_options)
        if not run.ended_at:
            reject_fields(OUTPUT_FIELDS | {"workers"})
    else:
        reject_fields(INPUT_FIELDS | OUTPUT_FIELDS)
        values.update(planned_quantity=read_quantity("planned_quantity", "生產數量", positive=True),
                      workers=read_workers())
    start = values["started_at"]
    now = utcnow()
    if local_datetime(start).date() != local_datetime(run.started_at).date():
        raise ValueError("上工時間須在原上工日內。")
    if start != run.started_at and start > now:
        raise ValueError("上工時間不能晚於目前時間。")
    if run.ended_at is None:
        if any(key in request.form for key in ("ended_at", "actual_quantity", "defect_quantity", "loss_rate")):
            raise ValueError("這筆報工仍在進行中，請從下工表單送出下工資料。")
        if values["job_id"] != run.job_id and db.session.scalar(select(ProductionRun.id).where(
                ProductionRun.user_id == run.user_id, ProductionRun.job_id == values["job_id"],
                ProductionRun.ended_at.is_(None), ProductionRun.deleted_at.is_(None)).limit(1)):
            raise ValueError("此品項已有一筆進行中的報工。")
        return values

    end = submitted_time("ended_at", "下工時間", run.ended_at)
    if end < start and end != run.ended_at:
        entered = request.form["ended_at"]
        earliest = start.replace(second=0, microsecond=0) if len(entered) == 16 else start.replace(microsecond=0)
        if end == earliest:
            end = start
    if end < start or (end != run.ended_at and end > now):
        raise ValueError("下工時間須在上工時間之後或相同，且不能晚於目前時間。")
    if ((start, end) != (run.started_at, run.ended_at)
            and local_datetime(start).date() != local_datetime(end).date()):
        raise ValueError("調整已下工紀錄的時間時，上工與下工須在同一天。")
    if run.is_material:
        return dict(values, ended_at=end, **material_output(source.output_options))
    actual = read_quantity("actual_quantity", "實際投入量")
    defects = read_quantity("defect_quantity", "不良數量")
    if defects > actual:
        raise ValueError("不良數量不可超過實際投入量。")
    return dict(values, ended_at=end, actual_quantity=actual, defect_quantity=defects, loss_rate=read_loss_rate(kind))


def maintained_run(run_id, *, admin_delete=False):
    if request.method == "POST":
        run = current_app.extensions["production_lock_run"](run_id, admin_delete=admin_delete)
        if request.form.getlist("revision") != [run_revision(run)]:
            abort(409, description="這筆報工已更新，請從報工查詢重新開啟。")
        return run
    if admin_delete and g.user.role != "admin":
        abort(403, description="僅限系統管理員刪除報工。")
    query = select(ProductionRun).where(ProductionRun.id == run_id, ProductionRun.deleted_at.is_(None))
    if not admin_delete:
        query = query.where(ProductionRun.user_id == g.user.id)
    return db.first_or_404(query)


def save_changes(run, changes, action):
    before = {field: getattr(run, field) for field in changes}
    for field, value in changes.items():
        setattr(run, field, value)
    run.version += 1
    detail = {"user_id": run.user_id, "job_id": run.job_id, "before": before, "after": changes}
    db.session.add(AuditLog(actor_id=g.user.id, action=action, target=str(run.id),
                            detail=json.dumps(detail, ensure_ascii=False, default=str)))
    try:
        bump_employee_revision(run.user_id)
        db.session.commit()
        notify_sheet_sync()
    except StaleDataError:
        db.session.rollback()
        abort(409, description="這筆報工已更新，請從報工查詢重新開啟。")


def register_maintenance(bp):
    @bp.route("/history/<int:run_id>/edit", methods=["GET", "POST"])
    def edit_run(run_id):
        run = maintained_run(run_id)
        error = None
        if request.method == "POST":
            try:
                values = editable_values(run)
                changes = {field: value for field, value in values.items() if value != getattr(run, field)}
                if changes:
                    save_changes(run, changes, "production_run_edited")
                flash("報工紀錄已儲存。" if changes else "這筆報工沒有變更。", "success")
                return redirect(report_url(run), code=303)
            except ValueError as exc:
                error = str(exc)
            except IntegrityError:
                db.session.rollback()
                conflict = db.session.scalar(select(ProductionRun.id).where(
                    ProductionRun.user_id == run.user_id, ProductionRun.job_id == values["job_id"],
                    ProductionRun.ended_at.is_(None), ProductionRun.deleted_at.is_(None),
                    ProductionRun.id != run.id).limit(1))
                if not conflict or run.ended_at is not None:
                    raise
                error = "此品項已有一筆進行中的報工。"
        candidates = select(ProductionJob).where(
            (ProductionJob.id == run.job_id) |
            (ProductionJob.deleted_at.is_(None) & (ProductionJob.id != run.job_id) &
             (ProductionJob.output_options.is_not(None) if run.is_material else ProductionJob.output_options.is_(None))))
        jobs = db.session.scalars(candidates.order_by(ProductionJob.name, ProductionJob.id)).all()
        selected = next((job for job in jobs if str(job.id) == request.form.get("job_id")), run.job)
        selected_kind = run.kind if selected.id == run.job_id else selected.kind
        return render_template("production/edit.html", run=run, jobs=jobs, revision=run_revision(run), error=error,
                               options_revision=options_revision,
                               selected=selected, selected_kind=selected_kind,
                               local_datetime=local_datetime, history_url=report_url(run)), 422 if error else 200

    @bp.route("/history/<int:run_id>/delete", methods=["GET", "POST"])
    def delete_run(run_id):
        run = maintained_run(run_id, admin_delete=True)
        if request.method == "POST":
            save_changes(run, {"deleted_at": utcnow()}, "production_run_deleted")
            flash("報工紀錄已刪除。", "success")
            return redirect(report_url(run), code=303)
        return render_template("production/delete.html", run=run, revision=run_revision(run), history_url=report_url(run))
