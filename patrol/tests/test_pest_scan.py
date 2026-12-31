"""One submitted inspection per scanned equipment label and approved browser."""
from datetime import timedelta
import re

from sqlalchemy import func, select

from models import db
from pest import SCAN_LIFETIME
from pest_models import PestPhoto, PestRecord
from test_app import FIXED_NOW, actors_only, application, approve_browser, login
from test_pest import auditors, form, jpeg, scanned_form


BOX = "/pest/check/box/1F-01"
LAMP = "/pest/check/lamp/1F-01"


def test_late_decoder_responses_cannot_reset_a_scan_on_an_approved_phone(application, auditors):
    client = application.test_client()
    login(client)
    approve_browser(client, auditors["inspector"])
    for asset in ("qr-frame.js", "patrol-scanner.js?v=scan-2", "vendor/jsqr-1.4.0.js", "pest.css"):
        response = client.get("/static/" + asset)
        assert response.status_code == 200 and "Set-Cookie" not in response.headers
    opened = client.post("/pest/scan", data={"label": BOX})
    assert opened.status_code == 303 and "Set-Cookie" in opened.headers
    assert 'name="submission_id"' in client.get(BOX).text


def test_missing_scan_cross_equipment_and_replaced_ticket_never_save_files(application, auditors):
    client = application.test_client()
    login(client)
    approve_browser(client, auditors["inspector"])
    assert client.get(BOX).location == "/pest"
    assert client.post(BOX, data=form(photos=jpeg())).status_code == 403
    for label in ("", "/c/a", BOX + "?q=1", "https://elsewhere.test" + BOX, [BOX, BOX]):
        assert client.post("/pest/scan", data={"label": label}).status_code == 400
    assert client.post("/pest/scan", data={"label": "/pest/check/box/1F-99"}).status_code == 404
    first = scanned_form(client, BOX)
    assert client.get(LAMP).location == "/pest"
    assert client.post(LAMP, data=first).status_code == 403
    assert client.post(BOX, data=form()).status_code == 403
    second = scanned_form(client, BOX)
    assert second["submission_id"] != first["submission_id"]
    assert client.post(BOX, data={**first, "photos": jpeg()}).status_code == 403
    assert db.session.scalar(select(func.count(PestRecord.id))) == 0
    assert client.post(BOX, data=second).status_code == 303
    assert client.get(BOX).location == "/pest"
    assert client.post(BOX, data=form(photos=jpeg())).status_code == 403
    assert db.session.scalar(select(func.count(PestRecord.id))) == 1
    assert db.session.scalar(select(func.count(PestPhoto.id))) == 0


def test_scan_window_is_fixed_and_binding_and_session_must_still_match(application, auditors, monkeypatch):
    client = application.test_client()
    login(client)
    user = auditors["inspector"]
    device = approve_browser(client, user)
    fields = scanned_form(client, BOX)
    deadline = FIXED_NOW + SCAN_LIFETIME
    monkeypatch.setitem(application.extensions, "pest_now_utc", lambda: deadline - timedelta(seconds=1))
    assert fields["submission_id"] in client.get(BOX).text
    monkeypatch.setitem(application.extensions, "pest_now_utc", lambda: deadline)
    assert client.post(BOX, data=fields).status_code == 403
    assert client.get(BOX).location == "/pest"
    fields = scanned_form(client, BOX)
    device.status = "revoked"
    db.session.commit()
    assert client.post(BOX, data=fields).status_code == 403
    approve_browser(client, user, "another-approved-test-browser")
    assert client.post(BOX, data=fields).status_code == 403
    fields = scanned_form(client, BOX)
    client.post("/logout")
    login(client)
    assert client.post(BOX, data=fields).status_code == 403
    assert db.session.scalar(select(func.count(PestRecord.id))) == 0


def test_scan_csrf_and_legacy_label_handoff_for_admin(application, auditors):
    client = application.test_client()
    login(client, "manager")
    approve_browser(client, auditors["manager"])
    application.config["CSRF_ENABLED"] = True
    for path in ("/dashboard", "/pest", "/pest/pending", "/pest/history"):
        html = client.get(path).text
        scan = re.search(r'<form method="post" action="/pest/scan" data-pest-scan hidden>(.*?)</form>', html, re.S)[1]
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', scan)[1]
        assert 'name="label"' in scan
    assert client.post("/pest/scan", data={"label": BOX}).status_code == 400
    assert client.get(BOX).location == "/pest"
    launched = client.post("/pest/scan", data={"label": BOX, "csrf_token": csrf})
    assert launched.status_code == 303 and launched.location == BOX
    rendered = client.get(BOX)
    identifier = re.search(r'name="submission_id" value="([^"]+)"', rendered.text)[1]
    fields = form(submission_id=identifier)
    assert client.post(BOX, data=fields).status_code == 400
    assert client.post(BOX, data={**fields, "csrf_token": csrf}).status_code == 303
    assert db.session.scalars(select(PestRecord)).one().code == "1F-01"
