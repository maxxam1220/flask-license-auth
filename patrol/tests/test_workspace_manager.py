"""The patrol manager runs field operations without system or manufacturing settings."""
from urllib.parse import urlsplit

import pytest

from account_roles import account_role_choice, role_label
from models import DeviceBinding, IssueEvent, User, db
from safety_leave import SafetyLeaveExclusion
from scale_models import Scale, seed_scales
from test_app import PASSWORD, application, login, record, seeded
from test_classification_management import form_revision
from test_features import feature_point
from test_general_manager_role import assign
from test_issues import action, admin_client
from test_quality_auditor import Links
from test_safety_leave import new_leave
from test_scales import scan, submit


SETTINGS = ("/admin/points", "/admin/users", "/admin/devices", "/admin/login-records")


@pytest.fixture
def workspace(application, seeded):
    # The shared fixture's username "manager" is the full system administrator.
    admin = admin_client(application)
    operator = seeded["colleague"]
    assert assign(admin, operator, "manager").status_code == 302
    staff = application.test_client()
    assert login(staff, operator.username).location == "/dashboard"
    return admin, staff, operator


def test_manager_creation_and_demotion_invalidate_previous_access(application, seeded):
    admin = admin_client(application)
    assert '<option value="manager">管理員</option>' in admin.get("/admin/users").text
    assert assign(admin, seeded["manager"], "manager").status_code == 400
    data = {"role": "manager", "username": "shift.lead", "display_name": "值班人員",
            "password": PASSWORD, "simple_executor_ui": "1"}
    assert admin.post("/admin/users/create", data=data).status_code == 302
    operator = db.session.scalar(db.select(User).where(User.username == data["username"]))
    assert operator.role == account_role_choice(operator) == "manager"
    assert role_label(operator) == "管理員" and operator.must_change_password
    assert operator.patrol_category is None and not operator.simple_executor_ui
    staff = application.test_client()
    assert login(staff, operator.username).location == "/change-password"
    fresh = PASSWORD + "-changed"
    assert staff.post("/change-password", data={
        "current_password": PASSWORD, "new_password": fresh, "confirm_password": fresh,
    }).location == "/dashboard"
    assert staff.get("/scales/status").status_code == 200
    version = operator.auth_version
    assert assign(admin, operator, "safety").status_code == 302
    assert operator.auth_version == version + 1
    assert urlsplit(staff.get("/scales/status").location).path == "/login"
    assert login(staff, operator.username, password=fresh).location == "/dashboard"
    for path in ("/scales/status", "/pest", "/admin/users"):
        assert staff.get(path).status_code == 403


def test_all_settings_routes_reject_manager_and_hide_links(application, seeded, workspace):
    admin, staff, operator = workspace
    assert set(SETTINGS) <= Links(admin.get("/dashboard").text).targets
    for path in ("/dashboard", "/ready", "/records", "/missed", "/safety-leave", "/issues",
                 "/devices", "/pest", "/scales/", "/scales/status"):
        page = staff.get(path)
        assert page.status_code == 200, path
        links = Links(page.text).targets
        assert not any(link.startswith(SETTINGS) for link in links), path
        assert 'id="admin-nav-label"' not in page.text and "管理設定" not in page.text
        if path == "/dashboard":
            assert {"/pest", "/scales/", "/ready", "/records", "/missed", "/issues", "/safety-leave"} <= links
            assert 'aria-label="巡檢分類"' in page.text

    assert staff.post("/devices/request", data={"label": "待審手機"}).status_code == 302
    binding = db.session.scalar(db.select(DeviceBinding).where(DeviceBinding.user_id == operator.id))
    ids = {"binding_id": binding.id, "user_id": operator.id, "point_id": seeded["daily"].id}
    # Check actual registered methods, including print, revision and bulk endpoints.
    # The legacy /admin/issues/... endpoints are field operations.
    for rule in application.url_map.iter_rules():
        if rule.rule.startswith(SETTINGS):
            path = rule.build(ids, append_unknown=False)[1]
            for method in rule.methods & {"GET", "POST"}:
                assert staff.open(path, method=method).status_code == 403, (method, path)
    revision = form_revision(admin, "/admin/users", f"/admin/users/{operator.id}/update")
    assert assign(staff, operator, "admin", revision=revision).status_code == 403
    assert binding.status == "pending" and operator.role == "manager"


def test_manager_reports_all_teams_and_handles_another_users_issue_and_leave(application, seeded, workspace):
    _, staff, operator = workspace
    owner = seeded["inspector"]
    general = feature_point("daily", "general", code="G-01")
    engineering = feature_point("daily", "general", code="E-01")
    engineering.inspection_team = "engineering"
    records = [record(owner, point) for point in (seeded["daily"], general, engineering)]
    for entry in records:
        entry.note = "紀錄-" + entry.point_code
    row = records[-1]
    row.is_abnormal = True
    db.session.commit()
    report = staff.get(f"/records/export?user_id={owner.id}").text
    assert all(entry.note in report for entry in records)
    filtered = staff.get("/records/export?category=general&inspection_team=engineering").text
    assert row.note in filtered and "紀錄-G-01" not in filtered and "紀錄-1F-A01" not in filtered
    assert staff.get("/records?stage=execution").status_code == 200
    assert row.note in staff.get("/issues").text
    assert action(staff, row).status_code == 302
    event = db.session.scalar(db.select(IssueEvent))
    assert event.action == "resolved" and event.actor_id == operator.id
    assert f"/admin/issues/{row.id}/reopen" in Links(staff.get(f"/records/{row.id}").text).targets
    assert action(staff, row, "reopen", event.id).status_code == 302
    assert row.issue.status == "open"

    inspector = application.test_client()
    login(inspector, owner.username)
    assert new_leave(inspector).status_code == 302
    entry = db.session.scalar(db.select(SafetyLeaveExclusion))
    assert staff.post(f"/safety-leave/{entry.id}/cancel").status_code == 302
    assert entry.cancelled_by == operator.id


def test_manager_can_manage_scales_and_pest_but_needs_device_approval(workspace):
    admin, staff, operator = workspace
    seed_scales(db.session.connection())
    db.session.commit()
    scale = db.session.scalar(db.select(Scale).order_by(Scale.id))
    tag = "/scales/tag/" + scale.qr_token
    assert "/pest/labels" in Links(staff.get("/pest").text).targets
    assert staff.get("/pest/history").status_code == 200
    board = staff.get("/scales/status").text
    assert "/scales/labels" in Links(board).targets and "data-edit-scale" in board
    assert staff.get("/scales/labels").status_code == 200
    assert staff.post("/scales/scan", data={"label": tag}).location == "/devices"
    assert staff.post("/devices/request", data={"label": "管理員手機"}).status_code == 302
    binding = db.session.scalar(db.select(DeviceBinding).where(DeviceBinding.user_id == operator.id))
    assert admin.post(f"/admin/devices/{binding.id}/approve").status_code == 302
    assert submit(staff, scan(staff, tag)).status_code == 303
    assert scale.borrower_id == operator.id


def test_manager_cannot_enter_manufacturing_via_bookmarks_or_shared_login(application, workspace):
    _, staff, operator = workspace
    alternate = application.test_client()
    assert login(staff, operator.username, next="/production/").location == "/dashboard"
    assert alternate.post("/production/login", data={
        "username": operator.username, "password": PASSWORD, "next": "/production/history",
    }).location == "/dashboard"
    for client in (staff, alternate):
        assert client.get("/dashboard").status_code == 200
        assert client.get("/production/login").location == "/dashboard"
        for path in ("/production/", "/production/analytics", "/production/history", "/production/qrs"):
            assert client.get(path).status_code == 403, path
        assert client.post("/production/qrs").status_code == 403
