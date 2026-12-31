"""Device-scoped online check cards, independent of regular patrol attendance."""
from datetime import datetime, timedelta, timezone
import io
import re
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from PIL import Image, ImageChops
import pytest
import qrcode
from sqlalchemy import func, select
from werkzeug.datastructures import MultiDict

import pest
from account_roles import ACCOUNT_CHOICES
from models import DeviceBinding, Inspection, db
from pest_catalog import KINDS, POINTS, QUESTIONS_BY_KIND
from pest_models import PestPhoto, PestRecord
from test_app import actors_only, application, approve_browser, login, rendered_contexts


@pytest.fixture
def auditors(application, actors_only):
    choice = ACCOUNT_CHOICES["quality_auditor"]
    for username in ("inspector", "colleague"):
        user = actors_only[username]
        user.role, user.patrol_category = choice.role, choice.category
    db.session.commit()
    return actors_only


def jpeg():
    output = io.BytesIO()
    Image.new("RGB", (30, 15), "green").save(output, format="JPEG")
    output.seek(0)
    return output, "phone.jpg"


def form(**changes):
    fields = dict(submission_id=str(uuid4()), q1="yes", q2="no", q3="yes", q4="no", note="現場確認")
    fields.update(changes)
    return fields


def scan(client, path):
    response = client.post("/pest/scan", data={"label": path})
    assert response.status_code == 303 and response.location == path
    page = client.get(path)
    assert page.status_code == 200
    return page


def scanned_form(client, path, **changes):
    page = scan(client, path)
    ticket = re.search(r'name="submission_id" value="([^"]+)"', page.text)[1]
    return form(submission_id=ticket, **changes)


def count(model):
    return db.session.scalar(select(func.count()).select_from(model))


def test_catalog_distinct_equipment_codes_and_source_locations():
    assert [sum(key[0] == kind for key in POINTS) for kind in KINDS] == [51, 24, 33]
    assert POINTS["box", "B1F-02"].location == "B1"
    assert POINTS["lamp", "B1F-02"].location == "B1F"
    assert set(POINTS) >= {("bait", "1F-33"), ("box", "4MF-01"), ("lamp", "4MF-01")}
    assert ("lamp", "1F-10") not in POINTS
    assert QUESTIONS_BY_KIND["lamp"][-2:] == ("清潔", "更換黏蚊紙")
    assert QUESTIONS_BY_KIND["box"] == QUESTIONS_BY_KIND["bait"]


def test_check_preserves_scan_across_login_and_requires_approved_device(application, auditors):
    client = application.test_client()
    path = "/pest/check/box/1F-01"
    login_page = urlsplit(client.get(path).location)
    assert login_page.path == "/login" and parse_qs(login_page.query)["next"] == [path]
    assert login(client, next=path).location == path
    assert client.get(path).location == "/pest"
    binding_page = client.post("/pest/scan", data={"label": path}).location
    assert urlsplit(binding_page).path == "/devices"
    assert client.get(binding_page).status_code == 200
    assert client.post(path, data=form()).status_code == 403
    pending_page = client.post("/devices/request", data={"label": "病媒手機"}, follow_redirects=True)
    assert pending_page.status_code == 200 and "綁定申請已送出" in pending_page.text
    device = db.session.scalar(select(DeviceBinding).where(DeviceBinding.user_id == auditors["inspector"].id))
    assert device.status == "pending"
    admin = application.test_client()
    login(admin, "manager")
    assert admin.post(f"/admin/devices/{device.id}/approve").status_code == 302
    assert login(client, next=path).location == path
    assert client.get(path).location == "/pest"
    assert client.post(path, data=form()).status_code == 403
    page = scan(client, path)
    assert 'name="submission_id"' in page.text
    for question in QUESTIONS_BY_KIND["box"]:
        assert question in page.text
    assert client.get("/pest/check/lamp/1F-10").status_code == 404
    assert client.get("/pest/check/box/1F-1").status_code == 404
    floor = client.get("/pest?kind=box&floor=B1")
    assert "B1F-01" in floor.text and "B1F-02" in floor.text and 'href="/pest/check/' not in floor.text


def test_validation_retry_and_shared_auditor_photos(application, auditors, monkeypatch):
    client = application.test_client()
    login(client)
    approve_browser(client, auditors["inspector"])
    path = "/pest/check/lamp/1F-01"
    fields = scanned_form(client, path)
    invalid = MultiDict(fields)
    invalid.add("q1", "no")
    assert client.post(path, data=invalid).status_code == 400
    assert client.post(path, data={**fields, "q3": ""}).status_code == 400
    assert client.post(path, data={**fields, "photos": (io.BytesIO(b"bad"), "bad.jpg")}).status_code == 400
    assert client.post(path, data={**fields, "photos": [jpeg() for _ in range(4)]}).status_code == 400
    assert count(PestRecord) == 0
    notified = []
    monkeypatch.setattr(pest, "notify_pest_sync", lambda: notified.append(True))
    posted = client.post(path, data={**fields, "photos": jpeg()})
    assert posted.status_code == 303
    assert client.post(path, data=fields).location == posted.location
    assert notified == [True]
    record = db.session.scalars(select(PestRecord)).one()
    assert record.kind == "lamp" and record.code == "1F-01" and record.location == "1F"
    assert record.answers == [True, False, True, False] and record.inspector == auditors["inspector"].display_name
    assert count(Inspection) == 0
    photo_id = record.photos[0].id
    photo_path = f"/pest/photos/{photo_id}"
    assert client.get(photo_path).data.startswith(b"\xff\xd8\xff")
    assert 'href="/pest/pending#pest-points"' in client.get(posted.location).text
    colleague = application.test_client()
    login(colleague, "colleague")
    assert record.note in colleague.get("/pest/history").text
    # The saved lamp receipt belongs to a different point.
    assert client.post("/pest/check/box/1F-01", data=fields).status_code == 403
    assert count(PestRecord) == 1
    assert colleague.get(photo_path).status_code == 200
    assert record.note in colleague.get(posted.location).text


def test_quota_while_photos_wait_for_sync_and_text_only(application, auditors, monkeypatch):
    client = application.test_client()
    login(client)
    approve_browser(client, auditors["inspector"])
    path = "/pest/check/bait/1F-33"
    monkeypatch.setattr(pest, "STAGING_LIMIT", 1)
    fields = scanned_form(client, path)
    assert client.post(path, data={**fields, "photos": jpeg()}).status_code == 503
    assert count(PestRecord) == 0 and count(PestPhoto) == 0
    assert client.post(path, data=fields).status_code == 303
    assert count(PestRecord) == 1 and count(PestPhoto) == 0
    monkeypatch.setattr(pest, "STAGING_LIMIT", 1024 * 1024)
    assert client.post(path, data=scanned_form(client, path, photos=jpeg())).status_code == 303
    staged = db.session.scalars(select(PestPhoto)).one()
    monkeypatch.setattr(pest, "STAGING_LIMIT", staged.size_bytes)
    pending = scanned_form(client, path)
    assert client.post(path, data={**pending, "photos": jpeg()}).status_code == 503
    staged.drive_id = "uploaded-file"
    staged.data = None
    db.session.commit()
    assert client.post(path, data={**pending, "photos": jpeg()}).status_code == 303


def test_print_labels_scope_and_filters(application, auditors):
    client = application.test_client()
    login(client)
    empty = client.get("/pest/labels?kind=bait&floor=4F")
    assert empty.status_code == 200 and "data-print" not in empty.text
    assert client.get("/pest/qr/box/1F-01.png").mimetype == "image/png"
    assert application.config["PEST_SHEET_URL"] in client.get("/pest").text
    admin = application.test_client()
    login(admin, "manager")
    page = admin.get("/pest/labels?kind=lamp&floor=4F")
    assert page.status_code == 200
    assert page.text.count("data:image/png;base64,") == 2
    assert "4F-01" in page.text and "4F-02" in page.text and "4F-03" not in page.text
    image = admin.get("/pest/qr/box/1F-01.png")
    assert image.mimetype == "image/png" and image.data != admin.get("/pest/qr/lamp/1F-01.png").data
    expected = qrcode.make(application.config["PUBLIC_BASE_URL"] + "/pest/check/box/1F-01",
                           box_size=6, border=4, error_correction=qrcode.constants.ERROR_CORRECT_M)
    actual = Image.open(io.BytesIO(image.data)).convert("L")
    assert actual.size == expected.size
    assert ImageChops.difference(actual, expected.convert("L")).getbbox() is None
    approve_browser(admin, auditors["manager"])
    path = "/pest/check/box/4MF-01"
    assert admin.post(path, data=scanned_form(admin, path)).status_code == 303


def station_view(client, application, path):
    with rendered_contexts(application) as rendered:
        response = client.get(path)
    assert response.status_code == 200
    return rendered[-1][1], response.text


def station_marks(html):
    groups = re.findall(r'<details\b([^>]*\bpest-group\b[^>]*)>(.*?)</details>', html, re.S)
    assert len(groups) == 3
    marks = {}
    for attributes, body in groups:
        assert not re.search(r'\bopen\b', attributes)
        summary = re.search(r'<summary\b[^>]*>(.*?)</summary>', body, re.S)[1]
        kind, = [key for key, label in KINDS.items() if label in summary]
        for state, cell in re.findall(r'<li\b[^>]*\bpest-station-(done|pending)\b[^>]*>(.*?)</li>', body, re.S):
            assert '<a ' not in cell
            code = re.search(r'<span\b[^>]*\bpest-station-code\b[^>]*>\s*([^<>\s]+)\s*</span>', cell)[1]
            hidden = re.search(r'<span\b[^>]*\bsr-only\b[^>]*>\s*([^<>]+?)\s*</span>', cell)
            assert hidden and hidden[1] == ("已巡" if state == "done" else "待巡")
            assert (kind, code) not in marks
            marks[kind, code] = state
    return marks


def test_weekly_progress_shared_by_point_across_users_and_taipei_week_boundary(application, auditors, monkeypatch):
    # Taipei Monday 2026-12-07 00:00 and Sunday 2026-12-13 23:59:59.999999.
    start = datetime(2026, 12, 6, 16, tzinfo=timezone.utc)
    end = start + timedelta(days=7)
    tick = timedelta(microseconds=1)
    first, second = application.test_client(), application.test_client()
    login(first)
    login(second, "colleague")
    approve_browser(first, auditors["inspector"])
    approve_browser(second, auditors["colleague"])

    def inspect(who, path, when):
        monkeypatch.setitem(application.extensions, "pest_now_utc", lambda: when)
        target = "/pest/check/" + path
        assert who.post(target, data=scanned_form(who, target)).status_code == 303

    inspect(first, "box/1F-02", start - tick)
    inspect(first, "box/1F-01", start)
    inspect(second, "box/1F-01", start + tick)
    inspect(second, "lamp/1F-01", end - tick)
    assert count(PestRecord) == 4
    assert db.session.scalar(select(func.count()).select_from(PestRecord).where(PestRecord.synced_at.is_(None))) == 4
    home, home_text = station_view(second, application, "/pest")
    assert home["monday"].isoformat() == "2026-12-07" and home["sunday"].isoformat() == "2026-12-13"
    assert home["completed"] == 2 and home["total"] == 108
    assert len(home["points"]) == 108 and home["done_by_kind"] == {"box": 1, "lamp": 1}
    assert "2026/12/07" in home_text and "2026/12/13" in home_text and 'href="/pest/pending#pest-points"' in home_text
    assert "已巡 1 / 51 站 · 待巡 50 站" in home_text
    assert "已巡 1 / 24 站 · 待巡 23 站" in home_text
    assert "已巡 0 / 33 站 · 待巡 33 站" in home_text
    pending, pending_text = station_view(first, application, "/pest/pending")
    done = {("box", "1F-01"), ("lamp", "1F-01")}
    expected = {key: "done" if key in done else "pending" for key in POINTS}
    for context, html in ((pending, pending_text), (home, home_text)):
        assert len(context["points"]) == 108 and context["completed_points"] == done
        assert station_marks(html) == expected
        assert 'id="pest-points"' in html
    filtered, _ = station_view(second, application, "/pest/pending?kind=box&floor=1F")
    assert filtered["completed"] == 2 and filtered["total"] == 108
    assert [p.code for p in filtered["points"]] == [f"1F-{number:02d}" for number in range(1, 15)]
    # A new inspection at the next Monday midnight counts only in that new week.
    monkeypatch.setitem(application.extensions, "pest_now_utc", lambda: end)
    new_week, _ = station_view(first, application, "/pest/pending")
    assert new_week["completed"] == 0 and len(new_week["points"]) == 108
    inspect(second, "bait/1F-01", end)
    following, _ = station_view(second, application, "/pest/pending")
    assert following["done_by_kind"] == {"bait": 1} and len(following["points"]) == 108


def test_all_stations_complete_including_checks_from_previous_roles(application, actors_only):
    legacy = actors_only["inspector"]
    instant = application.extensions["pest_now_utc"]().replace(tzinfo=None)
    db.session.add_all(PestRecord(submission_id=str(uuid4()), kind=p.kind, code=p.code, location=p.location,
                                  user_id=legacy.id, inspector=legacy.display_name, answers=[True] * 4,
                                  created_at=instant) for p in POINTS.values())
    db.session.commit()
    client = application.test_client()
    login(client, "manager")
    summary, message = station_view(client, application, "/pest/pending")
    assert summary["completed"] == 108 and len(summary["points"]) == 108
    assert station_marks(message) == {key: "done" for key in POINTS}
    all_points, _ = station_view(client, application, "/pest")
    assert len(all_points["points"]) == 108
