"""Check packaging-only accounts from account setup through their scanner entry points."""
from urllib.parse import parse_qs, urlsplit

import pytest

from account_roles import account_role_choice, can_access_scales, can_view_scale_status, role_label
from i18n import translate
from models import DeviceBinding, User, db
from scale_models import Scale, seed_scales
from test_app import PASSWORD, actors_only, application, login, seeded
from test_frontend_navigation import Anchors, mobile_links
from test_general_manager_role import assign
from test_quality_auditor import Links


@pytest.fixture
def management(application, seeded):
    seed_scales(db.session.connection())
    db.session.commit()
    admin = application.test_client()
    login(admin, "manager")
    return admin


@pytest.mark.parametrize("role,home", [
    ("packaging_line", "/scales/"),
    ("packaging_admin", "/scales/status"),
    ("packaging_supervisor", "/scales/status"),
    ("manager", "/scales/status"),
    ("admin", "/scales/status"),
    ("inspector", "/dashboard"),
])
def test_shared_scale_login_qr_respects_role_and_language(application, actors_only, role, home):
    user = actors_only["inspector"]
    user.role, user.ui_language = role, "vi"
    if role != "inspector":
        user.patrol_category = None
    db.session.commit()
    client = application.test_client()
    entry = "/login?next=/scales/status"
    for lang in ("zh-Hant", "vi", "id"):
        page = client.get(entry + "&lang=" + lang)
        assert page.status_code == 200 and f'<html lang="{lang}">' in page.text
        assert translate("登入磅秤管理", lang) in page.text
        assert 'name="next" value="/scales/status"' in page.text
        assert "data-qr-start" not in page.text
    assert '<html lang="zh-Hant">' in client.get(entry).text
    assert "登入巡檢系統" in client.get("/login?lang=id").text
    assert "登入製造報工系統" in client.get("/production/login?next=/scales/status").text
    result = client.post("/login?lang=id", data={"username": user.username, "password": PASSWORD,
                                                "next": "/scales/status"})
    assert result.location == home
    assert '<html lang="vi">' in client.get(home).text
    if role == "inspector":
        assert client.get("/scales/").status_code == 403
    else:
        assert client.get(entry).location == home
        assert translate("請先完成裝置綁定", "vi") in client.get("/scales/").text
        assert db.session.query(DeviceBinding).count() == 0


def test_scale_login_keeps_context_on_form_errors(application):
    client = application.test_client()
    data = {"username": "unknown", "password": "invalid", "next": "/scales/status"}
    for csrf, status in ((True, 400), (False, 200)):
        application.config["CSRF_ENABLED"] = csrf
        page = client.post("/login?lang=id", data=data)
        assert page.status_code == status
        assert translate("登入磅秤管理", "id") in page.text
        assert 'name="next" value="/scales/status"' in page.text
    assert "登入巡檢系統" in client.get("/login?next=//unrelated.example/scales/status").text


@pytest.mark.parametrize("role,label,language,may_view", [
    ("packaging_line", "包裝產線", "vi", False),
    ("packaging_line", "包裝產線", "id", False),
    ("packaging_admin", "包裝行政", "zh-Hant", True),
    ("packaging_admin", "包裝行政", "vi", True),
    ("packaging_admin", "包裝行政", "id", True),
    ("packaging_supervisor", "包裝主管", "zh-Hant", True),
    ("packaging_supervisor", "包裝主管", "vi", True),
    ("packaging_supervisor", "包裝主管", "id", True),
])
def test_packaging_login_password_setup_binding_and_navigation(application, management, role, label, language, may_view):
    assert f'<option value="{role}">{label}</option>' in management.get("/admin/users").text
    created = management.post("/admin/users/create", data={
        "username": "pack.staff", "display_name": "包裝測試", "role": role, "ui_language": language,
        "password": PASSWORD, "simple_executor_ui": "1",
    })
    assert created.status_code == 302
    user = db.session.scalar(db.select(User).where(User.username == "pack.staff"))
    assert user.role == account_role_choice(user) == role
    assert role_label(user) == label and user.ui_language == language
    assert user.patrol_category is None and not user.simple_executor_ui
    assert user.must_change_password and can_access_scales(user) and can_view_scale_status(user) is may_view
    staff = application.test_client()
    # A shared bookmark must never land packaging personnel in another workspace.
    response = staff.post("/production/login", data={
        "username": user.username, "password": PASSWORD, "next": "/production/history",
    })
    assert response.location == "/change-password"
    setup = staff.get("/change-password")
    assert setup.status_code == 200 and "data-qr-start" not in setup.text
    assert urlsplit(staff.get("/scales/").location).path == "/change-password"
    fresh = PASSWORD + "-pack"
    home = "/scales/status" if may_view else "/scales/"
    assert staff.post("/change-password", data={
        "current_password": PASSWORD, "new_password": fresh, "confirm_password": fresh,
    }).location == home
    assert staff.get("/").location == staff.get("/login?next=/dashboard").location == home
    assert staff.get("/api/ui-preferences").get_json()["home_url"] == home
    assert staff.post("/logout").location == "/login"
    assert staff.post("/login", data={"username": user.username, "password": fresh}).location == home
    assert staff.post("/devices/request", data={"label": "我的手機"}).status_code == 302
    binding = db.session.scalar(db.select(DeviceBinding).where(DeviceBinding.user_id == user.id))
    assert binding.status == "pending"
    assert management.post(f"/admin/devices/{binding.id}/approve").status_code == 302
    assert translate("這個瀏覽器已核准，可以掃描磅秤。", language) in staff.get("/devices").text
    nav = ["/scales/status", "/scales/", "/devices"] if may_view else ["/scales/", "/devices"]
    sheet_url = application.config["SCALE_SHEET_URL"]
    for path in nav + ["/change-password"]:
        page = staff.get(path)
        assert page.status_code == 200 and "camera=(self)" in page.headers["Permissions-Policy"]
        assert translate(label, language) in page.text
        mobile = mobile_links(page)
        assert [link["href"] for link in mobile] == nav
        if path in nav:
            assert [link["href"] for link in mobile if link.get("aria-current") == "page"] == [path]
        allowed = set(nav) | {
            "/change-password", "/logout", "/scales/scan", "", f"/devices/{binding.id}/revoke",
        }
        if path == "/scales/status":
            allowed.add(urlsplit(sheet_url).path)
            assert [a.get("href") for a in Anchors(page.text).links].count(sheet_url) == 1
            assert translate("雲端資料", language) in page.text
            assert "data-edit-scale" not in page.text and "scale-editor" not in page.text
        else:
            assert sheet_url not in page.text
        assert set(nav) <= Links(page.text).targets <= allowed
        assert "data-scales-only" in page.text and "data-scales-scan" in page.text
        assert "data-offline-open" not in page.text and "offline-update.js" not in page.text
        assert 'data-offline-workspace="false"' in page.text
        assert "data-pest-scan" not in page.text and "scanner-fallback" not in page.text
        assert page.text.count("data-qr-start") == 2
        assert 'data-qr-entry="desktop"' in page.text and 'data-qr-entry="header"' in page.text
    assert staff.get("/scales/status?panel=1").status_code == (200 if may_view else 403)
    assert staff.get("/scales/labels").status_code == 403
    assert staff.post("/scales/edit").status_code == 403
    assert staff.post("/logout").location == "/login"
    dest = urlsplit(staff.post("/scales/action", data={"ticket": "expired"}).location)
    assert dest.path == "/login" and parse_qs(dest.query)["next"] == ["/scales/"]


@pytest.mark.parametrize("role", ["packaging_admin", "packaging_supervisor"])
def test_packaging_role_changes_invalidate_sessions_and_block_other_workspaces(application, management, seeded, role):
    user = seeded["inspector"]
    staff = application.test_client()
    login(staff)
    assert assign(management, user, role).status_code == 302
    assert urlsplit(staff.get("/dashboard").location).path == "/login"
    assert login(staff, next="/scales/status?panel=1").location == "/scales/status"
    for path in ("/dashboard", "/ready", "/records", "/records/export", "/issues", "/missed",
                 "/safety-leave", "/offline", "/api/offline/prepare", "/pest", "/pest/history",
                 f"/c/{seeded['daily'].qr_token}", "/production/", "/production/qrs",
                 "/admin/users", "/admin/devices", "/admin/points"):
        assert staff.get(path).status_code == 403, path
    for path in ("/pest/scan", "/admin/users/create", "/production/qrs", "/api/offline/sync",
                 f"/c/{seeded['daily'].qr_token}/confirm"):
        assert staff.post(path).status_code == 403, path
    assert assign(management, user, "packaging_line").status_code == 302
    assert urlsplit(staff.get("/scales/status").location).path == "/login"
    assert login(staff, next="/scales/status").location == "/scales/"
    assert staff.get("/scales/status").status_code == 403
    assert assign(management, user, "safety").status_code == 302
    assert urlsplit(staff.get("/scales/").location).path == "/login"
    assert login(staff, next="/scales/").location == "/dashboard"
    assert staff.get("/scales/").status_code == 403


def test_supervisor_with_no_password_change_still_needs_device_approval(application, management, seeded):
    user = seeded["inspector"]
    assert assign(management, user, "packaging_supervisor").status_code == 302
    assert not user.must_change_password
    staff = application.test_client()
    assert login(staff).location == "/scales/status"
    assert "包裝主管" in staff.get("/scales/status").text
    scale = db.session.scalar(db.select(Scale).order_by(Scale.id))
    label = {"label": f"/scales/tag/{scale.qr_token}"}
    assert staff.post("/scales/scan", data=label).location == "/devices"
    assert staff.post("/devices/request", data={"label": "測試裝置"}).status_code == 302
    binding = db.session.scalar(db.select(DeviceBinding).where(DeviceBinding.user_id == user.id))
    assert binding.status == "pending"
    assert staff.post("/scales/scan", data=label).location == "/devices"
    assert staff.post(f"/admin/devices/{binding.id}/approve").status_code == 403
    assert management.post(f"/admin/devices/{binding.id}/approve").status_code == 302
    assert staff.post("/scales/scan", data=label).location == "/scales/"
    with staff.session_transaction() as session:
        ticket = session["scale_scan"]["id"]
    assert staff.post("/scales/action", data={"ticket_id": ticket, "action": "borrow"}).status_code == 303
    assert scale.borrower_id == user.id


def test_scales_are_visible_to_system_admin_but_hidden_from_unrelated_roles(application, management, seeded):
    dashboard = management.get("/dashboard")
    assert "/scales/" in Links(dashboard.text).targets and "data-scales-access" in dashboard.text
    assert "/scales/labels" in Links(management.get("/scales/status").text).targets
    staff = application.test_client()
    for role in ("safety", "general_manager", "general_executor", "quality_auditor", "production_worker"):
        assert assign(management, seeded["inspector"], role).status_code == 302
        login(staff, next="/scales/")
        landing = staff.get("/", follow_redirects=True)
        assert landing.status_code == 200
        assert all(not path.startswith("/scales/") for path in Links(landing.text).targets)
        for path in ("/scales/", "/scales/status", "/scales/labels"):
            assert staff.get(path).status_code == 403, (role, path)
        assert staff.post("/scales/scan").status_code == 403
        assert staff.post("/scales/action").status_code == 403
