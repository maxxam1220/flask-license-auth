"""Check the pest-only role at the same account, QR, and navigation entry points used on site."""
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

import pytest

from account_roles import account_role_choice
from models import DeviceBinding, Inspection, InspectionPhoto, User, db
from pest_models import PestRecord
from test_app import PASSWORD, application, approve_browser, login, record, seeded
from test_classification_management import form_revision
from test_general_manager_role import assign
from test_pest import form, jpeg, scan, scanned_form


CHECK = "/pest/check/box/1F-01"


class Links(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.targets = set()
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attr = {"a": "href", "form": "action"}.get(tag)
        if attr:
            url = dict(attrs).get(attr)
            if url:
                self.targets.add(urlsplit(url).path)


def assert_pest_navigation(page):
    paths = Links(page.text).targets
    assert "/pest" in paths
    blocked = {"/dashboard", "/ready", "/records", "/missed", "/issues", "/offline", "/safety-leave"}
    assert not paths.intersection(blocked)
    assert not any(path.startswith(("/admin/", "/production/", "/c/", "/api/offline/")) for path in paths)
    return paths


def test_admin_creates_auditor_first_password_then_original_qr_and_phone_binding(application, seeded):
    admin, staff = application.test_client(), application.test_client()
    login(admin, "manager")
    assert 'value="quality_auditor"' in admin.get("/admin/users").text
    assert admin.post("/admin/users/create", data={"username": "qa.new", "display_name": "品保同仁",
        "password": PASSWORD, "role": "quality_auditor", "simple_executor_ui": "1"}).status_code == 302
    user = db.session.scalar(db.select(User).where(User.username == "qa.new"))
    assert user.role == account_role_choice(user) == "quality_auditor" and user.patrol_category is None
    assert user.must_change_password and not any((user.simple_executor_ui, user.general_manager_title, user.engineering_inspector_title))
    anonymous = urlsplit(staff.get(CHECK).location)
    assert anonymous.path == "/login" and parse_qs(anonymous.query)["next"] == [CHECK]
    assert urlsplit(login(staff, user.username, next=CHECK).location).path == "/change-password"
    assert urlsplit(staff.get(CHECK).location).path == "/change-password"
    new = PASSWORD + "-qa"
    assert staff.post("/change-password", data={"current_password": PASSWORD, "new_password": new,
                                               "confirm_password": new}).location == CHECK
    assert staff.get(CHECK).location == "/pest"
    unbound = staff.post("/pest/scan", data={"label": CHECK})
    assert unbound.status_code == 303 and urlsplit(unbound.location).path == "/devices"
    assert staff.post(CHECK, data=form()).status_code == 403
    assert staff.post("/devices/request", data={"label": "稽核員手機"}).status_code == 302
    binding = db.session.scalars(db.select(DeviceBinding).where(DeviceBinding.user_id == user.id)).one()
    assert binding.status == "pending"
    assert admin.post(f"/admin/devices/{binding.id}/approve").status_code == 302
    assert CHECK not in Links(staff.get("/devices").text).targets
    assert staff.get(CHECK).location == "/pest"
    assert 'name="submission_id"' in scan(staff, CHECK).text
    other_phone = approve_browser(admin, seeded["manager"])
    assert staff.post(f"/devices/{other_phone.id}/revoke", data={"reviewed_status": "approved"}).status_code == 403
    assert other_phone.status == "approved"
    assert staff.post(f"/devices/{binding.id}/revoke", data={"reviewed_status": "approved"}).status_code == 302
    assert binding.status == "revoked"
    assert staff.post("/logout").location == "/login"
    assert urlsplit(staff.get("/pest/history").location).path == "/login"


def test_role_reassignment_blocks_previously_owned_patrol_data_and_invalidates_sessions(application, seeded):
    admin, staff = application.test_client(), application.test_client()
    user, point = seeded["inspector"], seeded["daily"]
    login(admin, "manager")
    assert assign(admin, user, "general_manager").status_code == 302
    login(staff, user.username)
    approved = approve_browser(staff, user)
    historic = record(user, point)
    evidence = b"private patrol photograph"
    photo = InspectionPhoto(inspection_id=historic.id, data=evidence, size_bytes=len(evidence), width=1, height=1)
    db.session.add(photo)
    db.session.commit()
    version = user.auth_version
    edit_path = f"/admin/users/{user.id}/update"
    previous_revision = form_revision(admin, "/admin/users", edit_path)
    assert assign(admin, user, "quality_auditor", revision=previous_revision).status_code == 302
    assert user.auth_version == version + 1 and user.check_password(PASSWORD)
    assert user.patrol_category is None and not user.general_manager_title and not user.engineering_inspector_title
    assert db.session.get(DeviceBinding, approved.id).status == "approved"
    assert assign(admin, user, "general", revision=previous_revision).status_code == 409
    assert urlsplit(staff.get("/pest").location).path == "/login"
    assert login(staff, user.username, next=f"/records/{historic.id}").location == "/pest"
    assert staff.get("/").location == "/pest"
    assert staff.get("/api/ui-preferences").get_json()["home_url"] == "/pest"
    for path in ("/dashboard", "/ready", "/dashboard/ready", "/records", "/records/export", "/missed",
                 "/issues", "/issues/export.xlsx", "/safety-leave", "/admin/users", "/admin/devices",
                 f"/records/{historic.id}", f"/photos/{photo.id}", f"/c/{point.qr_token}", "/offline",
                 "/api/offline/prepare", "/api/offline/status", "/api/offline/receipt/12345678-1234-4567-8abc-abcdef123456",
                 "/production/", "/production/history", "/production/analytics", "/production/qrs"):
        response = staff.get(path)
        assert response.status_code == 403 and evidence not in response.data, path
    for path in (f"/c/{point.qr_token}/confirm", "/api/offline/sync", "/production/qrs", "/admin/users/create"):
        assert staff.post(path).status_code == 403, path
    assert db.session.get(Inspection, historic.id).user_id == user.id
    assert assign(admin, user, "safety").status_code == 302
    assert urlsplit(staff.get(CHECK).location).path == "/login"
    login(staff, user.username)
    assert staff.get("/dashboard").status_code == 200 and staff.get(CHECK).status_code == 403


def test_admin_and_auditor_review_records_photos_and_print_labels(application, seeded):
    admin, staff = application.test_client(), application.test_client()
    login(admin, "manager")
    approve_browser(admin, seeded["manager"])
    user = seeded["inspector"]
    assert assign(admin, user, "quality_auditor").status_code == 302
    # A signed-out user can arrive at either site's login URL, including a saved production bookmark.
    assert staff.post("/production/login", data={"username": user.username, "password": PASSWORD,
                                                "next": "/production/history"}).location == "/pest"
    approve_browser(staff, user)
    for client, note in [(admin, "系統管理員檢查紀錄"), (staff, "稽核員檢查紀錄")]:
        assert client.post(CHECK, data=scanned_form(client, CHECK, note=note, photos=jpeg())).status_code == 303
    records = db.session.scalars(db.select(PestRecord)).all()
    assert len(records) == 2
    for viewer in (admin, staff):
        labels = viewer.get("/pest/labels?kind=box&floor=4MF")
        assert labels.status_code == 200 and 'data-print' in labels.text
        assert viewer.get("/pest/qr/box/1F-01.png").mimetype == "image/png"
        for row in records:
            assert row.note in viewer.get(f"/pest/history?record={row.id}").text
            assert viewer.get(f"/pest/photos/{row.photos[0].id}").data.startswith(b"\xff\xd8\xff")
    paths = assert_pest_navigation(staff.get("/pest"))
    assert {'/pest', '/pest/pending', '/pest/history', '/devices', '/change-password', '/logout'} <= paths
    assert {'/pest/labels', '/pest/points/new'} <= paths & Links(admin.get("/pest").text).targets
    scan(staff, CHECK)
    for path in ("/devices", "/change-password", "/pest", "/pest/pending", "/pest/history", CHECK):
        page = staff.get(path)
        assert page.status_code == 200 and "camera=(self)" in page.headers["Permissions-Policy"]
        assert_pest_navigation(page)
        assert 'data-pest-only' in page.text and 'data-offline-workspace="false"' in page.text
        assert 'data-offline-open' not in page.text and "offline-update.js" not in page.text
        assert page.text.count("data-qr-start") == 2  # desktop and mobile header variants
        assert 'data-qr-entry="desktop"' in page.text and 'data-qr-entry="header"' in page.text
    assert 'data-pest-only' not in admin.get("/pest").text
    assert "/pest" in Links(admin.get("/dashboard").text).targets
    assert admin.get("/admin/users").status_code == 200 and admin.get("/production/").status_code == 200


@pytest.mark.parametrize("role", ["safety", "general", "general_manager", "engineering", "general_executor", "production_worker"])
def test_other_roles_lose_all_pest_endpoints_and_navigation(application, seeded, role):
    admin, staff = application.test_client(), application.test_client()
    login(admin, "manager")
    user = seeded["inspector"]
    assert assign(admin, user, role).status_code == 302
    login(staff, user.username)
    approve_browser(staff, user)
    landing = staff.get("/", follow_redirects=True)
    assert landing.status_code == 200
    assert not any(path == "/pest" or path.startswith("/pest/") for path in Links(landing.text).targets)
    for path in ("/pest", "/pest/pending", CHECK, "/pest/history", "/pest/photos/1", "/pest/labels", "/pest/qr/box/1F-01.png", "/pest/points/new"):
        assert staff.get(path).status_code == 403, (role, path)
    assert staff.post("/pest/points/new", data={"kind":"box", "code":"5F-01", "location":"5F"}).status_code == 403
    assert staff.post(CHECK, data=form()).status_code == 403
    assert staff.post("/pest/scan", data={"label": CHECK}).status_code == 403
    assert db.session.scalar(db.select(db.func.count(PestRecord.id))) == 0
