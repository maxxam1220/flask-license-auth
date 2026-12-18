"""Reusable work-item and general-entry QR labels for production reporting."""

import base64
import io
import json

from flask import abort, current_app, flash, g, redirect, render_template, request, url_for
import qrcode
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from models import AuditLog, db
from production_models import KIND_LABELS, ProductionJob
from production_sheet_sync import notify_sheet_sync


NAME_LIMIT = ProductionJob.name.type.length


def name_error(name):
    if not name or not name.isprintable() or len(name) > NAME_LIMIT:
        return (f"請輸入 1 至 {NAME_LIMIT} 字的單行品項名稱。"
                f"(Nhập tên mặt hàng trên một dòng, từ 1 đến {NAME_LIMIT} ký tự.)")


def can_edit_job(user, job):
    return user.role == "admin" or user.id == job.created_by_id


def render_labels(items):
    labels = []
    for item in items:
        path = url_for(".job", token=item.token) if item else url_for(".home")
        address = current_app.config["PUBLIC_BASE_URL"].rstrip("/") + path
        image = qrcode.make(address, box_size=10, border=4, error_correction=qrcode.constants.ERROR_CORRECT_M)
        output = io.BytesIO()
        image.save(output, format="PNG")
        labels.append({
            "name": item.name if item else "製造報工入口", "address": address,
            "qr_png": base64.b64encode(output.getvalue()).decode("ascii"),
        })
    return render_template("production/print.html", labels=labels)


def register_qrs(bp):
    @bp.route("/qrs", methods=["GET", "POST"])
    def qrs():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            kind = request.form.get("kind", "finished")
            if error := name_error(name):
                flash(error, "error")
            elif kind not in KIND_LABELS or len(request.form.getlist("kind")) > 1:
                flash("請選擇有效的品項種類。", "error")
            else:
                user = current_app.extensions["production_lock_user"]()
                item = ProductionJob(name=name, kind=kind, created_by_id=user.id)
                db.session.add(item)
                try:
                    db.session.commit()
                except IntegrityError:
                    db.session.rollback()
                    if db.session.scalar(select(ProductionJob.id).where(ProductionJob.name == name)) is None:
                        raise
                    flash("同名品項已存在，可直接列印清單中的 QR Code。", "warning")
                else:
                    flash("品項已建立，可列印 QR Code。", "success")
                    return redirect(url_for(".qrs"), code=303)
            # Retain a valid selection when retrying a duplicate or invalid name.
            return redirect(url_for(".qrs", kind="semi" if kind == "semi" else None), code=303)
        jobs = db.session.scalars(select(ProductionJob).order_by(ProductionJob.name, ProductionJob.id)).all()
        return render_template("production/qrs.html", jobs=jobs, name_limit=NAME_LIMIT, can_edit_job=can_edit_job)

    @bp.route("/qrs/<int:job_id>/edit", methods=["GET", "POST"])
    def edit_job(job_id):
        user = current_app.extensions["production_lock_user"]() if request.method == "POST" else g.user
        job = db.get_or_404(ProductionJob, job_id)
        if not can_edit_job(user, job):
            abort(403, description="只有管理員或品項建立者可以編輯品項。")

        def form(error=None):
            return render_template("production/edit_job.html", job=job, name_limit=NAME_LIMIT,
                                   error=error), 422 if error else 200

        if request.method == "GET":
            return form()
        previous = request.form.get("original_name")
        # Older name-only forms can still rename, but never reclassify an item.
        prior_kind = job.kind
        kind = request.form.get("kind", prior_kind)
        if "kind" in request.form or "original_kind" in request.form:
            if (kind not in KIND_LABELS or len(request.form.getlist("kind")) != 1
                    or len(request.form.getlist("original_kind")) != 1):
                return form("請選擇有效的品項種類。")
            prior_kind = request.form["original_kind"]
        if previous != job.name or prior_kind != job.kind:
            abort(409, description="品項已更新，請從品項清單重新開啟。")
        name = request.form.get("name", "").strip()
        if error := name_error(name):
            return form(error)
        if name == previous and kind == prior_kind:
            flash("品項沒有變更。", "success")
            return redirect(url_for(".qrs"), code=303)
        try:
            # Compare on the write as well, so two editors cannot silently overwrite one another.
            changed = db.session.execute(update(ProductionJob).where(
                ProductionJob.id == job_id, ProductionJob.name == previous, ProductionJob.kind == prior_kind
            ).values(name=name, kind=kind))
            if changed.rowcount != 1:
                db.session.rollback()
                abort(409, description="品項已更新，請從品項清單重新開啟。")
            before, after = {"name": previous}, {"name": name}
            action = "production_job_renamed"
            if kind != prior_kind:
                action = "production_job_updated"
                before["kind"], after["kind"] = prior_kind, kind
            db.session.add(AuditLog(actor_id=user.id, action=action, target=str(job_id),
                                    detail=json.dumps({"before": before, "after": after}, ensure_ascii=False)))
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            if db.session.scalar(select(ProductionJob.id).where(ProductionJob.name == name,
                                                                ProductionJob.id != job_id)) is None:
                raise
            return form("同名品項已存在，請使用其他名稱。")
        if name != previous:
            notify_sheet_sync()
        flash("品項已更新，原 QR Code 可繼續使用。", "success")
        return redirect(url_for(".qrs"), code=303)

    @bp.get("/qrs/print")
    @bp.get("/qrs/<int:job_id>/print")
    def print_qr(job_id=None):
        item = db.get_or_404(ProductionJob, job_id) if job_id is not None else None
        return render_labels([item])

    @bp.get("/qrs/print/selection")
    def print_selection():
        choices = set(request.args.getlist("label"))
        if not choices:
            flash("請先勾選要列印的標籤。", "warning")
            return redirect(url_for(".qrs"))
        # Older saved print selections can still include the general entry label.
        include_entry = "entry" in choices
        choices.discard("entry")
        if any(not value.isascii() or not value.isdecimal() or len(value) > 10
               or not 1 <= int(value) <= 2147483647 for value in choices):
            abort(400, description="所選標籤編號無效。")
        ids = {int(value) for value in choices}
        jobs = db.session.scalars(select(ProductionJob).where(ProductionJob.id.in_(ids))
                                  .order_by(ProductionJob.name, ProductionJob.id)).all() if ids else []
        if len(jobs) != len(ids):
            abort(404, description="找不到所選的品項。")
        return render_labels(([None] if include_entry else []) + jobs)
