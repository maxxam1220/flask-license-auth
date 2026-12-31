"""Additional pest stations share the original QR, scan and weekly progress flow."""
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
import re
from threading import Barrier
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from sqlalchemy import inspect, select

from migrations import LATEST_VERSION, upgrade_schema
from models import SchemaVersion, User, db
from pest_catalog import POINTS
from pest_models import PestPhoto, PestRecord, PestStation
from test_app import actors_only, application, approve_browser, login
from test_pest import auditors, count, form, scanned_form, station_marks, station_view
from test_postgres_features import postgres_app


NEW = "/pest/points/new"
STATION = dict(kind="box", code="5f-01", location="五樓包裝區")
CHECK = "/pest/check/box/5F-01"


def create_and_print(client, **changes):
    fields = {**STATION, **changes}
    kind, code = fields["kind"], fields["code"].upper()
    result = client.post(NEW, data=fields)
    assert result.status_code == 303
    target = urlsplit(result.location)
    assert target.path == "/pest/labels"
    assert parse_qs(target.query) == {"kind": [kind], "code": [code]}
    page = client.get(result.location)
    assert page.status_code == 200 and page.text.count("data:image/png;base64,") == 1
    assert code in page.text and 'href="/pest/check/' not in page.text
    qr = client.get(f"/pest/qr/{kind}/{code}.png")
    assert qr.status_code == 200 and qr.mimetype == "image/png"
    assert b64encode(qr.data).decode("ascii") in page.text
    return qr.data


def test_auditor_adds_station_without_checking_in_and_scans_it_on_approved_phone(application, auditors):
    staff, admin = application.test_client(), application.test_client()
    login(staff)
    login(admin, "manager")
    assert NEW in staff.get("/pest").text
    create_and_print(staff)
    assert count(PestRecord) == 0
    summary, html = station_view(admin, application, "/pest/pending")
    assert summary["total"] == 109 and summary["completed"] == 0
    assert summary["totals_by_kind"]["box"] == 52
    assert station_marks(html) == {key: "pending" for key in [*POINTS, ("box", "5F-01")]}
    filtered, _ = station_view(staff, application, "/pest?floor=五樓包裝區")
    assert [(p.kind, p.code) for p in filtered["points"]] == [("box", "5F-01")]
    assert staff.get(CHECK).location == "/pest"
    assert urlsplit(staff.post("/pest/scan", data={"label": CHECK}).location).path == "/devices"
    approve_browser(staff, auditors["inspector"])
    assert staff.post(CHECK, data=form()).status_code == 403
    posted = staff.post(CHECK, data=scanned_form(staff, CHECK))
    assert posted.status_code == 303
    row = db.session.scalars(db.select(PestRecord)).one()
    assert (row.kind, row.code, row.location) == ("box", "5F-01", "五樓包裝區")
    history = admin.get(posted.location)
    assert "捕鼠盒 5F-01" in history.text and row.location in history.text
    updated, html = station_view(admin, application, "/pest/pending")
    assert updated["completed"] == 1 and station_marks(html)["box", "5F-01"] == "done"


def test_conflicts_preserve_old_and_new_labels_and_allow_other_equipment_types(application, auditors):
    admin, staff = application.test_client(), application.test_client()
    login(admin, "manager")
    login(staff)
    original = admin.get("/pest/qr/box/1F-01.png").data
    assert staff.post(NEW, data={**STATION, "code": "1f-01"}).status_code == 409
    assert staff.get("/pest/qr/box/1F-01.png").data == original
    box = create_and_print(admin)
    assert staff.post(NEW, data={**STATION, "code": "5F-01", "location": "別處"}).status_code == 409
    lamp = create_and_print(staff, kind="lamp")
    assert box != lamp
    all_points, _ = station_view(admin, application, "/pest")
    assert all_points["total"] == 110
    locations = {(p.kind, p.code): p.location for p in all_points["points"]}
    assert locations["box", "1F-01"] == "1F"
    assert locations["box", "5F-01"] == locations["lamp", "5F-01"] == "五樓包裝區"
    assert count(PestRecord) == 0


def test_invalid_station_fields_do_not_add_labels(application, auditors):
    client = application.test_client()
    login(client)
    for bad in ({"kind": "other"}, {"location": " "}, {"location": "樓" * 21},
                {"code": ""}, {"code": "A-1"}, {"code": "1F-123"}, {"code": "ABCDEFGHI-01"},
                {"code": "A/B-01"}, {"code": "5F-01?x=2"}):
        assert client.post(NEW, data={**STATION, **bad}).status_code == 400, bad
    summary, _ = station_view(client, application, "/pest")
    assert summary["total"] == 108
    create_and_print(client, code="abcd1234-99", kind="bait", location="樓" * 20)


def test_create_requires_pest_role_and_csrf_on_the_station_form(application, actors_only):
    client = application.test_client()
    assert urlsplit(client.get(NEW).location).path == "/login"
    login(client)  # An ordinary safety inspector.
    assert client.get(NEW).status_code == 403
    assert client.post(NEW, data=STATION).status_code == 403
    admin = application.test_client()
    login(admin, "manager")
    application.config["CSRF_ENABLED"] = True
    page = admin.get(NEW)
    assert page.status_code == 200
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", page.text, re.S)
    station_form, = [f for f in forms if 'name="code"' in f]
    assert 'name="kind"' in station_form and 'name="location"' in station_form
    token = re.search(r'name="csrf_token" value="([^"]+)"', station_form)[1]
    assert admin.post(NEW, data=STATION).status_code == 400
    create_and_print(admin, csrf_token=token)


def test_v27_upgrade_keeps_records_and_simultaneous_print_requests_add_one_station(postgres_app):
    with postgres_app.app_context():
        clients = []
        for name, role in (("quality", "quality_auditor"), ("manager", "admin")):
            user = User(username=name, role=role, display_name=name, password_hash="fixture",
                        must_change_password=False)
            db.session.add(user)
            db.session.flush()
            client = postgres_app.test_client()
            with client.session_transaction() as state:
                state.update(user_id=user.id, auth_version=user.auth_version, sid=uuid4().hex)
            clients.append(client)
        db.session.add(SchemaVersion(version=27))
        existing = PestRecord(submission_id=str(uuid4()), kind="box", code="1F-01", location="1F",
                              user_id=user.id, inspector=user.display_name, answers=[True] * 4,
                              photos=[PestPhoto(size_bytes=3, data=b"old")])
        db.session.add(existing)
        db.session.commit()
        db.session.remove()
        with db.engine.begin() as conn:
            PestStation.__table__.drop(conn)
            tables = set(inspect(conn).get_table_names())
        assert upgrade_schema(db.engine) == LATEST_VERSION
        assert set(inspect(db.engine).get_table_names()) == tables | {"patrol_pest_stations"}

    ready = Barrier(2)

    def submit(client):
        ready.wait(timeout=10)
        return client.post(NEW, data=STATION).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(submit, clients)) == [303, 409]
    with postgres_app.app_context():
        assert upgrade_schema(db.engine) == LATEST_VERSION
        assert db.session.scalars(select(PestStation)).one().code == "5F-01"
        assert db.session.scalars(select(PestRecord)).one().photos[0].data == b"old"
