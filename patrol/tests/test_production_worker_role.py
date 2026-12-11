"""Personnel administration can assign manufacturing-only accounts without a schema change."""
import pytest

from account_roles import account_role_choice, is_production_worker, role_label
from models import AuditLog, DeviceBinding, Inspection, User, db
from patrol_access import can_access_point, can_view_execution_records, patrol_scope
from test_app import PASSWORD, application, approve_browser, login, record, seeded  # noqa: F401
from test_classification_management import form_revision
from test_general_manager_role import assign


def test_manufacturing_role_in_create_edit_and_account_audit(application, seeded):
    admin = application.test_client()
    login(admin, "manager")
    assert '<option value="production_worker">製造報工員</option>' in admin.get("/admin/users").text
    result = admin.post("/admin/users/create", data={
        "username": "manufacturing.worker", "display_name": "報工人員", "password": PASSWORD,
        "role": "production_worker", "simple_executor_ui": "1",
    })
    assert result.status_code == 302
    user = db.session.scalar(db.select(User).where(User.username == "manufacturing.worker"))
    assert user.active and user.must_change_password and user.check_password(PASSWORD)
    assert (user.role, user.patrol_category, user.general_manager_title, user.engineering_inspector_title,
            user.simple_executor_ui) == ("production_worker", None, False, False, False)
    assert account_role_choice(user) == "production_worker" and role_label(user) == "製造報工員"
    assert is_production_worker(user) and not is_production_worker(None)
    assert not is_production_worker(seeded["manager"])
    assert patrol_scope(user) == "" and not can_access_point(user, seeded["daily"])
    assert not can_view_execution_records(user)
    assert db.session.scalar(db.select(DeviceBinding.id).where(DeviceBinding.user_id == user.id)) is None
    assert '<option value="production_worker" selected>製造報工員</option>' in admin.get("/admin/users").text
    assert db.session.scalar(db.select(AuditLog.detail).where(
        AuditLog.target == user.username, AuditLog.action == "user_created")) == "production_worker"
    assert assign(admin, seeded["manager"], "production_worker").status_code == 400


@pytest.mark.parametrize("previous", ["engineering", "general_manager", "general_executor", "admin"])
def test_reassignment_clears_old_scope_preserves_history_and_revokes_old_login(application, seeded, previous):
    admin, old_client = application.test_client(), application.test_client()
    login(admin, "manager")
    user = seeded["inspector"]
    historic = record(user, seeded["daily"])
    assert assign(admin, user, previous).status_code == 302
    if previous == "general_executor":
        user.simple_executor_ui = True
        db.session.commit()
    assert login(old_client, user.username).status_code == 302
    old_binding = approve_browser(old_client, user)
    version, original_password = user.auth_version, user.password_hash
    revision = form_revision(admin, "/admin/users", f"/admin/users/{user.id}/update")
    assert assign(admin, user, "production_worker", revision=revision).status_code == 302
    assert user.auth_version == version + 1 and user.password_hash == original_password
    assert (user.role, user.patrol_category, user.general_manager_title, user.engineering_inspector_title,
            user.simple_executor_ui) == ("production_worker", None, False, False, False)
    assert db.session.get(Inspection, historic.id).user_id == user.id
    assert db.session.get(DeviceBinding, old_binding.id).status == "approved"
    assert "/login" in old_client.get("/admin/users").location
    assert assign(admin, user, previous, revision=revision).status_code == 409
    assert assign(admin, user, "production_worker").status_code == 302 and user.auth_version == version + 1
    assert assign(admin, user, previous).status_code == 302
    assert account_role_choice(user) == previous and user.auth_version == version + 2
