"""Reusable work-item and general-entry QR labels for production reporting."""

import base64
import io

from flask import abort, current_app, flash, redirect, render_template, request, url_for
import qrcode
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from models import db
from production_models import ProductionJob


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
        name_limit = ProductionJob.name.type.length
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            if not name or not name.isprintable() or len(name) > name_limit:
                flash(f"請輸入 1 至 {name_limit} 字的單行品項名稱。"
                      f"(Nhập tên mặt hàng trên một dòng, từ 1 đến {name_limit} ký tự.)", "error")
            else:
                user = current_app.extensions["production_lock_user"]()
                item = ProductionJob(name=name, created_by_id=user.id)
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
        jobs = db.session.scalars(select(ProductionJob).order_by(ProductionJob.name, ProductionJob.id)).all()
        return render_template("production/qrs.html", jobs=jobs, name_limit=name_limit)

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
