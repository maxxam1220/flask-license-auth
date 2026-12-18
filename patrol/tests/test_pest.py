"""Device-scoped online check cards, independent of regular patrol attendance."""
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
from models import DeviceBinding, Inspection, db
from pest_catalog import KINDS, POINTS, QUESTIONS_BY_KIND
from pest_models import PestPhoto, PestRecord
from test_app import actors_only, application, approve_browser, login


@pytest.fixture
def general(application, actors_only):
    for username in ("inspector", "colleague"):
        actors_only[username].patrol_category = "general"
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


def test_check_preserves_scan_across_login_and_requires_approved_device(application, general):
    client = application.test_client()
    path = "/pest/check/box/1F-01"
    login_page = urlsplit(client.get(path).location)
    assert login_page.path == "/login" and parse_qs(login_page.query)["next"] == [path]
    assert login(client, next=path).location == path
    binding_page = client.get(path).location
    assert urlsplit(binding_page).path == "/devices"
    assert f'value="{path}"' in client.get(binding_page).text
    assert client.post(path, data=form()).status_code == 403
    pending_page = client.post("/devices/request", data={"label": "病媒手機", "next": path}, follow_redirects=True)
    assert pending_page.status_code == 200 and "綁定申請已送出" in pending_page.text
    device = db.session.scalar(select(DeviceBinding).where(DeviceBinding.user_id == general["inspector"].id))
    assert device.status == "pending"
    admin = application.test_client()
    login(admin, "manager")
    assert admin.post(f"/admin/devices/{device.id}/approve").status_code == 302
    assert f'href="{path}"' in client.get(binding_page).text
    assert login(client, next=path).location == path
    page = client.get(path)
    assert page.status_code == 200
    assert 'name="submission_id"' in page.text
    for question in QUESTIONS_BY_KIND["box"]:
        assert question in page.text
    assert client.get("/pest/check/lamp/1F-10").status_code == 404
    assert client.get("/pest/check/box/1F-1").status_code == 404
    assert client.get("/pest?kind=box&floor=B1").text.count('aria-label="填寫捕鼠盒') == 2


def test_validation_retry_and_personal_photos(application, general, monkeypatch):
    client = application.test_client()
    login(client)
    approve_browser(client, general["inspector"])
    path = "/pest/check/lamp/1F-01"
    ticket = re.search(r'name="submission_id" value="([^"]+)"', client.get(path).text)[1]
    fields = form(submission_id=ticket)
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
    assert record.answers == [True, False, True, False] and record.inspector == general["inspector"].display_name
    assert count(Inspection) == 0
    photo_id = record.photos[0].id
    photo_path = f"/pest/photos/{photo_id}"
    assert client.get(photo_path).data.startswith(b"\xff\xd8\xff")
    assert client.get(posted.location).status_code == 200
    colleague = application.test_client()
    login(colleague, "colleague")
    assert colleague.get(photo_path).status_code == 404
    assert colleague.get(posted.location).status_code == 404
    assert record.note not in colleague.get("/pest/history").text
    assert client.post("/pest/check/box/1F-01", data=fields).status_code == 409
    general["colleague"].general_manager_title = True
    db.session.commit()
    assert colleague.get(photo_path).status_code == 200
    assert record.note in colleague.get(posted.location).text


def test_quota_while_photos_wait_for_sync_and_text_only(application, general, monkeypatch):
    client = application.test_client()
    login(client)
    approve_browser(client, general["inspector"])
    monkeypatch.setattr(pest, "STAGING_LIMIT", 1)
    assert client.post("/pest/check/bait/1F-33", data=form(photos=jpeg())).status_code == 503
    assert count(PestRecord) == 0 and count(PestPhoto) == 0
    assert client.post("/pest/check/bait/1F-33", data=form()).status_code == 303
    assert count(PestRecord) == 1 and count(PestPhoto) == 0
    monkeypatch.setattr(pest, "STAGING_LIMIT", 1024 * 1024)
    assert client.post("/pest/check/bait/1F-33", data=form(photos=jpeg())).status_code == 303
    staged = db.session.scalars(select(PestPhoto)).one()
    monkeypatch.setattr(pest, "STAGING_LIMIT", staged.size_bytes)
    assert client.post("/pest/check/bait/1F-33", data=form(photos=jpeg())).status_code == 503
    staged.drive_id = "uploaded-file"
    staged.data = None
    db.session.commit()
    assert client.post("/pest/check/bait/1F-33", data=form(photos=jpeg())).status_code == 303


def test_print_labels_scope_and_filters(application, general):
    client = application.test_client()
    login(client)
    assert client.get("/pest/labels").status_code == 403
    assert client.get("/pest/qr/box/1F-01.png").status_code == 403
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
    approve_browser(admin, general["manager"])
    assert admin.post("/pest/check/box/4MF-01", data=form()).status_code == 303
    general["inspector"].engineering_inspector_title = True
    db.session.commit()
    for url in ("/pest", "/pest/check/lamp/1F-01", "/pest/history", "/pest/photos/1"):
        assert client.get(url).status_code == 403
