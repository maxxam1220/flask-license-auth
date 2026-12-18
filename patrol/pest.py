"""Online pest inspections, with a stable QR and check card per piece of equipment."""
import base64
from collections import Counter
from datetime import datetime, time, timedelta, timezone
from functools import lru_cache
import io
import re
from uuid import UUID, uuid4

from flask import Blueprint, Response, abort, current_app, flash, g, redirect, render_template, request, session, url_for
import qrcode
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from account_roles import account_role_choice
from images import PhotoValidationError, process_uploads
from missed import period_bounds
from models import TAIPEI, db
from pest_catalog import KINDS, POINTS, QUESTIONS_BY_KIND
from pest_models import PestPhoto, PestRecord
from pest_sync import load_photo, notify_pest_sync


bp = Blueprint("pest", __name__, url_prefix="/pest")
STAGING_LIMIT = 32 * 1024 * 1024
FLOORS = tuple(dict.fromkeys(point.location for point in POINTS.values()))
TOTALS_BY_KIND = Counter(point.kind for point in POINTS.values())
LABEL_PATH = re.compile(r"/pest/check/(box|lamp|bait)/([A-Z0-9]+-[0-9]{2})")
SCAN_LIFETIME = timedelta(minutes=15)
SCAN_REQUIRED = "請使用上方 SCAN 掃描現場設備的 QR 標籤，再填寫檢查表。"


def can_access_pest(user):
    return account_role_choice(user) in ("admin", "quality_auditor")


@bp.before_request
def require_pest_user():
    if not g.get("user"):
        return redirect(url_for("login", next=request.full_path.rstrip("?")))
    if not can_access_pest(g.user):
        abort(403, description="此帳號沒有病媒巡檢權限。")


@bp.context_processor
def pest_context():
    allowed = can_access_pest(g.get("user"))
    return {"kinds": KINDS, "sheet_url": current_app.config.get("PEST_SHEET_URL", "") if allowed else ""}


def _point(kind, code):
    point = POINTS.get((kind, code))
    if point is None:
        abort(404, description="找不到這個病媒點位。")
    return point


def _kind_filter():
    kind = request.args.get("kind", "")
    if kind and kind not in KINDS:
        abort(400, description="病媒類別無效。")
    return kind


def _point_list():
    kind, floor = _kind_filter(), request.args.get("floor", "")
    if floor and floor not in FLOORS:
        abort(400, description="病媒點位樓層無效。")
    points = [p for p in POINTS.values() if (not kind or p.kind == kind) and (not floor or p.location == floor)]
    return dict(points=points, selected_kind=kind, selected_floor=floor, floors=FLOORS)


def _station_page(pending_only):
    selection = _point_list()
    today = current_app.extensions["pest_now_utc"]().astimezone(TAIPEI).date()
    monday, sunday = period_bounds(today, "weekly")
    start = datetime.combine(monday, time.min, TAIPEI).astimezone(timezone.utc).replace(tzinfo=None)
    end = start + timedelta(days=7)
    query = select(PestRecord.kind, PestRecord.code).where(
        PestRecord.created_at >= start, PestRecord.created_at < end).distinct()
    completed = POINTS.keys() & set(db.session.execute(query))
    done_by_kind = Counter(kind for kind, _ in completed)
    return render_template("pest/home.html", **selection, pending_only=pending_only, monday=monday, sunday=sunday,
                           total=len(POINTS), completed=len(completed), completed_points=completed, done_by_kind=done_by_kind,
                           totals_by_kind=TOTALS_BY_KIND)


@bp.get("", strict_slashes=False)
def home():
    return _station_page(pending_only=False)


@bp.get("/pending")
def pending():
    return _station_page(pending_only=True)


@bp.post("/scan")
def scan():
    # The existing printed path identifies the station. Only an authenticated
    # scanner POST can start a form. Do not accept a user-supplied return URL.
    labels = request.form.getlist("label")
    match = LABEL_PATH.fullmatch(labels[0]) if len(labels) == 1 else None
    if not match:
        abort(400, description="請掃描本站的病媒設備 QR Code。")
    point = _point(*match.groups())
    user = current_app.extensions["pest_lock_user"]()
    if not can_access_pest(user):
        abort(403)
    binding = current_app.extensions["pest_device_binding"]()
    if not binding or binding.status != "approved":
        session.pop("pest_scan", None)
        flash("請先完成手機綁定，核准後再用上方 SCAN 掃描設備。", "info")
        return redirect(url_for("devices"), code=303)

    # One pending form per signed login. The UUID is also the database's
    # unique submission key, so concurrent retries cannot create a second row.
    session["pest_scan"] = {
        "point": [point.kind, point.code], "user": user.id, "version": user.auth_version,
        "binding": binding.id, "id": str(uuid4()),
        "issued": current_app.extensions["pest_now_utc"]().timestamp(),
    }
    return redirect(url_for(".check", kind=point.kind, code=point.code), code=303)


def _active_scan(point, user, binding):
    ticket = session.get("pest_scan")
    if (not ticket or not binding or binding.status != "approved"
            or ticket["user"] != user.id or ticket["version"] != user.auth_version
            or ticket["binding"] != binding.id or ticket["point"] != [point.kind, point.code]):
        return None
    age = current_app.extensions["pest_now_utc"]().timestamp() - ticket["issued"]
    if not 0 <= age < SCAN_LIFETIME.total_seconds():
        session.pop("pest_scan", None)
        return None
    return ticket["id"]


def _check_page(point, submission_id, answers, note="", error="", status=200):
    return render_template("pest/check.html", point=point, questions=QUESTIONS_BY_KIND[point.kind],
                           scan_minutes=int(SCAN_LIFETIME.total_seconds() // 60),
                           submission_id=submission_id, answers=answers, note=note, error=error), status


def _previous_submission(submission_id, point, user):
    record = db.session.scalar(select(PestRecord).where(PestRecord.submission_id == submission_id))
    if record is None:
        return None
    if (record.user_id, record.kind, record.code) != (user.id, point.kind, point.code):
        abort(403, description=SCAN_REQUIRED)
    flash("這份表單已送出，請查看原紀錄。", "info")
    return redirect(url_for(".history", record=record.id), code=303)


def _has_photo_space(photos):
    if db.engine.dialect.name == "postgresql":
        db.session.execute(text("SELECT pg_advisory_xact_lock(714032610324)"))
    used = db.session.scalar(select(func.coalesce(func.sum(PestPhoto.size_bytes), 0)).where(PestPhoto.data.is_not(None)))
    return used + sum(p["size_bytes"] for p in photos) <= STAGING_LIMIT


@bp.route("/check/<kind>/<code>", methods=["GET", "POST"])
def check(kind, code):
    point = _point(kind, code)
    user = current_app.extensions["pest_lock_user"]() if request.method == "POST" else g.user
    if not can_access_pest(user):
        abort(403, description="此帳號沒有病媒巡檢權限。")
    binding = current_app.extensions["pest_device_binding"]()
    active_id = _active_scan(point, user, binding)
    if request.method == "GET":
        if not active_id:
            flash(SCAN_REQUIRED, "info")
            return redirect(url_for(".home"))
        return _previous_submission(active_id, point, user) or _check_page(point, active_id, [""] * 4)
    if not binding or binding.status != "approved":
        abort(403, description="此瀏覽器尚未核准，請先完成手機綁定。")
    submission_id = request.form.get("submission_id", "")
    try:
        valid_id = str(UUID(submission_id)) == submission_id and len(request.form.getlist("submission_id")) == 1
    except ValueError:
        valid_id = False
    if not valid_id:
        abort(403, description=SCAN_REQUIRED)
    previous = _previous_submission(submission_id, point, user)
    if previous is not None:
        return previous
    if submission_id != active_id:
        abort(403, description=SCAN_REQUIRED)
    answers = [request.form.get(f"q{i}", "") for i in range(1, 5)]
    note = request.form.get("note", "").replace("\r\n", "\n").replace("\r", "\n").strip()

    def form_error(message, status=400):
        if any(file.filename for file in request.files.getlist("photos")):
            message += " 請重新選擇照片後送出。"
        return _check_page(point, submission_id, answers, note, message, status)

    if any(request.form.getlist(f"q{i}") not in (["yes"], ["no"]) for i in range(1, 5)):
        return form_error("四個檢查項目都需要勾選「是」或「否」。")
    if len(note) > 2000 or any((ord(c) < 32 and c not in "\t\n") or ord(c) == 127 for c in note):
        return form_error("備註最多 2,000 字，請移除無法顯示的字元。")
    try:
        photos = process_uploads(request.files.getlist("photos"))
    except PhotoValidationError as exc:
        return form_error(str(exc))
    created_at = current_app.extensions["pest_now_utc"]().astimezone(timezone.utc).replace(tzinfo=None)
    record = PestRecord(submission_id=submission_id, kind=kind, code=code, location=point.location, created_at=created_at,
                        user_id=user.id, inspector=user.display_name, answers=[value == "yes" for value in answers],
                        note=note)
    db.session.add(record)
    try:
        # Reserve the submission ID. On SQLite this also obtains the write lock
        # before concurrent users can see the same remaining photo capacity.
        db.session.flush()
        if photos and not _has_photo_space(photos):
            db.session.rollback()
            return form_error("照片暫存空間已滿，本次尚未送出。請稍後再試或聯絡管理員。", 503)
        db.session.add_all(PestPhoto(record_id=record.id, data=p["data"], size_bytes=p["size_bytes"]) for p in photos)
        binding.last_seen_at = created_at
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        previous = _previous_submission(submission_id, point, user)
        if previous is None:
            raise
        return previous
    session.pop("pest_scan", None)
    notify_pest_sync()
    flash("病媒巡檢已儲存。", "success")
    return redirect(url_for(".history", record=record.id), code=303)


@bp.get("/history")
def history():
    kind = _kind_filter()
    query = select(PestRecord)
    if kind:
        query = query.where(PestRecord.kind == kind)
    focus_id = None
    if "record" in request.args:
        focus_id = request.args.get("record", type=int)
        if not focus_id or not 0 < focus_id <= 2147483647:
            abort(404)
        query = query.where(PestRecord.id == focus_id)
    page = request.args.get("page", 1, type=int)
    per_page = 20
    total = db.session.scalar(select(func.count()).select_from(query.subquery()))
    if focus_id and not total:
        abort(404)
    pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, pages))
    records = db.session.scalars(query.options(selectinload(PestRecord.photos))
                                 .order_by(PestRecord.created_at.desc(), PestRecord.id.desc())
                                 .offset((page - 1) * per_page).limit(per_page)).all()
    return render_template("pest/history.html", records=records, selection=kind, focus_id=focus_id,
                           questions_by_kind=QUESTIONS_BY_KIND,
                           pagination=dict(page=page, pages=pages, total=total, per_page=per_page))


@bp.get("/photos/<int:photo_id>")
def photo(photo_id):
    item = db.get_or_404(PestPhoto, photo_id)
    try:
        payload = load_photo(item)
    except OSError:
        abort(503, description="照片暫時無法讀取，請稍後再試。")
    return Response(payload, mimetype="image/jpeg", headers={"Cache-Control": "private, no-store"})


@lru_cache(maxsize=128)
def _qr_bytes(address):
    output = io.BytesIO()
    image = qrcode.make(address, box_size=6, border=4, error_correction=qrcode.constants.ERROR_CORRECT_M)
    image.save(output, format="PNG")
    return output.getvalue()


def _point_qr(point):
    path = url_for(".check", kind=point.kind, code=point.code)
    return _qr_bytes(current_app.config["PUBLIC_BASE_URL"].rstrip("/") + path)


@bp.get("/labels")
def labels():
    if g.user.role != "admin":
        abort(403)
    selection = _point_list()
    images = {(p.kind, p.code): "data:image/png;base64," + base64.b64encode(_point_qr(p)).decode("ascii")
              for p in selection["points"]}
    return render_template("pest/labels.html", **selection, qr_images=images)


@bp.get("/qr/<kind>/<code>.png")
def qr(kind, code):
    if g.user.role != "admin":
        abort(403)
    return Response(_point_qr(_point(kind, code)), mimetype="image/png")
