"""Online scale loans. Only an authenticated scanner POST opens a confirmation."""
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO
from math import ceil
import re
from uuid import uuid4

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for
import qrcode
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError

from account_roles import can_access_scales, can_view_scale_status, is_workspace_admin
from i18n import get_locale, t
from models import AuditLog, DeviceBinding, TAIPEI, db
from scale_models import Scale, ScaleEvent, scale_name
from scale_sync import notify_scale_sync


bp = Blueprint("scales", __name__, url_prefix="/scales")
LABEL = re.compile(r"/scales/tag/([a-zA-Z0-9_-]{32})")
TICKET_SECONDS = 180
CHARGE = timedelta(hours=8)
SCAN_AGAIN = "請使用上方 SCAN 重新掃描磅秤。"
CHANGED = "磅秤資料或狀態已變更，請重新掃描確認。"


@bp.before_request
def require_scale_user():
    if not g.get("user"):
        return redirect(url_for("login", next=request.path))
    if not can_access_scales(g.user):
        abort(403, description="此帳號沒有磅秤管理權限。")


def _now():
    return current_app.extensions["scales_now_utc"]().astimezone(timezone.utc).replace(tzinfo=None)


def _locked_user():
    user = current_app.extensions["scales_lock_user"]()
    if not can_access_scales(user):
        abort(403)
    return user


def _approved_device(*, lock=False):
    device = current_app.extensions["scales_device_binding"]()
    if device and lock:
        device = db.session.scalar(select(DeviceBinding).where(
            DeviceBinding.id == device.id, DeviceBinding.user_id == g.user.id
        ).with_for_update().execution_options(populate_existing=True))
    return device if device and device.status == "approved" else None


def _state(scale, now):
    if scale.borrower_id is not None:
        return "borrowed"
    if scale.charging_until and scale.charging_until > now:
        return "charging"
    return "available"


@dataclass(frozen=True)
class ScaleView:
    id: int
    code: str
    name: str
    version: int
    state: str
    mine: bool
    borrower: str
    borrowed_at: datetime | None
    ready_at: datetime | None
    remaining: int

    @property
    def numbered(self):
        return self.name == scale_name(self.code)

    @property
    def heading(self):
        return self.display_name if self.numbered else self.code

    @property
    def display_name(self):
        if self.numbered and get_locale() != "zh-Hant":
            return t("磅秤 {number}", number=self.code)
        if re.fullmatch(r"磅秤 [0-9]{2}", self.name):
            return t("磅秤 {number}", number=self.name[-2:])
        return self.name


def _view(scale, now):
    state = _state(scale, now)
    mine = scale.borrower_id == g.user.id
    visible = mine or can_view_scale_status(g.user)
    ready = scale.charging_until if state == "charging" else None
    return ScaleView(scale.id, scale.code, scale.name, scale.version, state, mine,
                     (scale.borrower_name or "") if visible else "", scale.borrowed_at if visible else None,
                     ready, ceil((ready - now).total_seconds()) if ready else 0)


def _ticket_seconds(ticket, user, device, now):
    if (not ticket or not device or ticket["device"] != device.id or ticket["user"] != user.id
            or ticket["auth"] != user.auth_version):
        return 0
    age = now.replace(tzinfo=timezone.utc).timestamp() - ticket["issued"]
    return ceil(TICKET_SECONDS - age) if 0 <= age < TICKET_SECONDS else 0


@bp.get("/", strict_slashes=False)
def home():
    device = _approved_device()
    now = _now()
    ticket = session.get("scale_scan")
    seconds = _ticket_seconds(ticket, g.user, device, now)
    scanned = None
    if ticket:
        scale = db.session.get(Scale, ticket["scale"]) if seconds else None
        if scale and scale.version == ticket["version"]:
            scanned = _view(scale, now)
        else:
            session.pop("scale_scan", None)
            flash(CHANGED if seconds else SCAN_AGAIN, "info")
    loans = db.session.scalars(select(Scale).where(Scale.borrower_id == g.user.id)
                               .order_by(Scale.borrowed_at.desc(), Scale.id))
    return render_template("scales/home.html", loans=[_view(item, now) for item in loans],
                           scanned=scanned, ticket_id=ticket["id"] if scanned else "",
                           scan_seconds=seconds if scanned else 0, device_approved=device is not None)


@bp.post("/scan")
def scan():
    session.pop("scale_scan", None)
    labels = request.form.getlist("label")
    match = LABEL.fullmatch(labels[0]) if len(labels) == 1 else None
    if not match:
        abort(400, description="請掃描本站的磅秤 QR Code。")
    user = _locked_user()
    device = _approved_device(lock=True)
    if not device:
        flash("請先完成手機綁定，核准後再用上方 SCAN 掃描磅秤。", "info")
        return redirect(url_for("devices"), code=303)
    scale = db.session.scalar(select(Scale).where(Scale.qr_token == match[1]))
    if scale is None:
        abort(404, description="找不到這張磅秤標籤，請聯絡系統管理員。")
    # Keep the QR secret out of the signed session. Bind this scan to the
    # displayed version so a later borrower cannot be returned by mistake.
    session["scale_scan"] = dict(id=str(uuid4()), user=user.id, auth=user.auth_version, device=device.id,
                                 scale=scale.id, version=scale.version,
                                 issued=_now().replace(tzinfo=timezone.utc).timestamp())
    return redirect(url_for(".home"), code=303)


def _conflict():
    db.session.rollback()
    session.pop("scale_scan", None)
    flash(CHANGED, "info")
    return redirect(url_for(".home"), code=303)


@bp.post("/action")
def action():
    ticket = session.get("scale_scan")
    if not ticket or request.form.getlist("ticket_id") != [ticket["id"]]:
        abort(403, description=SCAN_AGAIN)
    actions = request.form.getlist("action")
    if actions not in (["borrow"], ["return"]):
        abort(400, description=SCAN_AGAIN)
    user = _locked_user()
    device = _approved_device(lock=True)
    scale = db.session.scalar(select(Scale).where(Scale.id == ticket["scale"])
                              .with_for_update().execution_options(populate_existing=True))
    # Clock read after locking: waiting for another transaction may change
    # either the scan lifetime or the time remaining on a charge.
    now = _now()
    if not _ticket_seconds(ticket, user, device, now):
        session.pop("scale_scan", None)
        abort(403, description=SCAN_AGAIN)
    if not scale or scale.version != ticket["version"]:
        return _conflict()

    returning = actions == ["return"]
    state = _state(scale, now)
    if returning:
        if state != "borrowed":
            return _conflict()
    else:
        if state == "charging":
            abort(409, description="磅秤尚在充電，充滿 8 小時後才能借用。")
        if state != "available":
            return _conflict()
        scale.borrower_id, scale.borrower_username, scale.borrower_name = user.id, user.username, user.display_name
        scale.borrowed_at = now
        scale.charging_until = None

    ready_at = now + CHARGE if returning else None
    heading = _view(scale, now).heading
    # A colleague may return this unit. Record the original borrower and
    # the signed-in operator before clearing the loan.
    db.session.add(ScaleEvent(
        submission_id=ticket["id"], action=actions[0], scale_id=scale.id, scale_number=scale.code,
        scale_name=scale.name, borrower_id=scale.borrower_id, borrower_username=scale.borrower_username,
        borrower_name=scale.borrower_name, actor_id=user.id, actor_username=user.username, actor_name=user.display_name,
        created_at=now, borrowed_at=scale.borrowed_at, charging_until=ready_at,
    ))
    if returning:
        scale.borrower_id = scale.borrower_username = scale.borrower_name = scale.borrowed_at = None
        scale.charging_until = ready_at
    device.last_seen_at = now
    try:
        db.session.commit()
    except StaleDataError:
        return _conflict()
    except IntegrityError:
        db.session.rollback()
        if db.session.scalar(select(ScaleEvent.id).where(ScaleEvent.submission_id == ticket["id"])):
            return _conflict()
        raise
    session.pop("scale_scan", None)
    notify_scale_sync()
    if returning:
        local = ready_at.replace(tzinfo=timezone.utc).astimezone(TAIPEI)
        flash(t("{code} 已歸還，請接上充電器。預計 {time} 充滿。", code=heading, time=f"{local:%m/%d %H:%M:%S}"), "success")
    else:
        flash(t("已借用 {code}。歸還時請再次掃描同一台磅秤。", code=heading), "success")
    return redirect(url_for(".home"), code=303)


@bp.get("/status")
def status():
    if not can_view_scale_status(g.user):
        abort(403, description="此帳號無法查看全部磅秤狀態。")
    now = _now()
    scales = [_view(item, now) for item in db.session.scalars(select(Scale).order_by(Scale.id))]
    pending = db.session.scalar(select(func.count(ScaleEvent.id)).where(ScaleEvent.synced_at.is_(None)))
    panel = request.args.get("panel") == "1"
    return render_template("scales/_board.html" if panel else "scales/status.html",
                           scales=scales, pending_sync=pending, sheet_url=current_app.config["SCALE_SHEET_URL"])


@bp.post("/edit")
def edit():
    user = _locked_user()
    if not is_workspace_admin(user):
        abort(403)
    if any(len(request.form.getlist(key)) != 1 for key in ("scale_id", "version", "code", "name")):
        abort(400)
    scale_id = request.form.get("scale_id", type=int)
    if not scale_id or not 0 < scale_id <= 2147483647:
        abort(400)
    scale = db.session.scalar(select(Scale).where(Scale.id == scale_id)
                              .with_for_update().execution_options(populate_existing=True))
    if not scale:
        abort(404)
    code, name = request.form["code"].strip().upper(), request.form["name"].strip()
    # Keep the default name in sync on code-only edits. Explicit names take precedence.
    if name == scale.name == scale_name(scale.code):
        name = scale_name(code)
    if (not 1 <= len(code) <= 30 or not 1 <= len(name) <= 80
            or not code.isprintable() or not name.isprintable()):
        flash("編號限 1 至 30 字，名稱限 1 至 80 字，請勿使用控制字元。", "error")
    elif request.form.get("version", type=int) != scale.version:
        flash("磅秤資料已更新，請核對後再修改。", "info")
    elif (scale.code, scale.name) != (code, name):
        db.session.add(AuditLog(actor_id=user.id, action="scale_updated", target=str(scale.id),
                                detail=f"{scale.code} {scale.name} → {code} {name}"))
        scale.code, scale.name = code, name
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("磅秤編號已使用，請改用其他編號。", "error")
        except StaleDataError:
            db.session.rollback()
            flash("磅秤資料已更新，請核對後再修改。", "info")
        else:
            flash("磅秤資料已更新，原 QR 標籤仍可使用。", "success")
    return redirect(url_for(".status"), code=303)


@bp.get("/labels")
def labels():
    if not is_workspace_admin(g.user):
        abort(403)
    items = list(db.session.scalars(select(Scale).order_by(Scale.id)))
    tokens = {item.id: item.qr_token for item in items}

    def qr_data(scale_id):
        buffer = BytesIO()
        qrcode.make("/scales/tag/" + tokens[scale_id], box_size=10, border=4).save(buffer, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")

    now = _now()
    return render_template("scales/labels.html", scales=[_view(item, now) for item in items], qr_data=qr_data)
