"""Production-only staff use shared credentials with manufacturing-only access."""
from datetime import timezone
from decimal import Decimal
from urllib.parse import urlsplit

from sqlalchemy import select

from models import Inspection, InspectionPhoto, TAIPEI, User, db
from production_models import ProductionJob, ProductionRun
from test_app import PASSWORD, application, approve_browser, login, record, rendered_contexts, seeded
from test_classification_management import form_revision
from test_production_flow import finish_form, start_form


def sign_in(client, username, password, path="/production/login", **fields):
    return client.post(path, data={"username": username, "password": password, **fields})


def change_role(admin, user, choice):
    path = f"/admin/users/{user.id}/update"
    response = admin.post(path, data={"display_name": user.display_name, "active": "on", "role": choice,
                                     "expected_state": form_revision(admin, "/admin/users", path)})
    assert response.status_code == 302


def test_admin_creates_worker_shared_login_first_password_and_logout(application, seeded):
    admin = application.test_client()
    login(admin, "manager")
    assert b'value="production_worker"' in admin.get("/admin/users").data
    assert admin.post("/admin/users/create", data={
        "username": "prod.new", "display_name": "製造新進員工", "role": "production_worker", "password": PASSWORD
    }).status_code == 302
    worker = db.session.scalar(select(User).where(User.username == "prod.new"))
    assert worker.role == "production_worker" and worker.patrol_category is None
    assert worker.must_change_password and not worker.general_manager_title and not worker.engineering_inspector_title

    staff = application.test_client()
    assert urlsplit(staff.get("/").location).path == "/login"
    response = sign_in(staff, worker.username, PASSWORD, path="/login", next="/dashboard")
    assert urlsplit(response.location).path == "/production/change-password"
    assert urlsplit(staff.get("/production/history").location).path == "/production/change-password"
    fresh = PASSWORD + "new"
    changed = staff.post("/production/change-password", data={
        "current_password": PASSWORD, "new_password": fresh, "confirm_password": fresh, "next": "/records"})
    assert changed.location == "/production/"
    assert staff.get("/").location == "/production/"
    assert staff.get("/login").location == "/production/"
    assert staff.get("/api/ui-preferences").get_json()["home_url"] == "/production/"
    assert staff.post("/logout").location == "/production/login"
    assert urlsplit(staff.get("/production/history").location).path == "/production/login"
    for entry in ("/login", "/production/login"):
        assert sign_in(staff, worker.username, PASSWORD, path=entry).status_code == 200
        assert urlsplit(staff.get("/production/").location).path == "/production/login"
        assert sign_in(staff, worker.username, fresh, path=entry, next="/dashboard").location == "/production/"
        assert staff.post("/production/logout").location == "/production/login"


def test_role_change_revokes_patrol_session_even_for_own_previous_photos_and_approved_device(application, seeded):
    admin, staff = application.test_client(), application.test_client()
    employee, point = seeded["inspector"], seeded["daily"]
    login(admin, "manager")
    login(staff, employee.username)
    approve_browser(staff, employee)
    receipt = record(employee, point)
    evidence = b"private-patrol-photo"
    photo = InspectionPhoto(inspection_id=receipt.id, data=evidence, size_bytes=len(evidence), width=1, height=1)
    db.session.add(photo)
    db.session.commit()
    photo_url = f"/photos/{photo.id}"
    assert staff.get(photo_url).data == evidence

    old_version = employee.auth_version
    change_role(admin, employee, "production_worker")
    assert employee.auth_version == old_version + 1 and employee.check_password(PASSWORD)
    assert urlsplit(staff.get("/production/history").location).path == "/production/login"
    assert urlsplit(staff.get(photo_url).location).path == "/login"
    assert sign_in(staff, employee.username, PASSWORD, next=photo_url).location == "/production/"

    for path in ("/dashboard", "/ready", "/dashboard/ready", "/records", "/records/export", "/missed",
                 "/missed/export", "/issues", "/issues/export.xlsx", "/devices", "/safety-leave", "/offline",
                 "/admin/login-records", "/admin/points", "/admin/points/print", "/admin/users", "/admin/devices",
                 f"/records/{receipt.id}", f"/checkins/{receipt.id}", photo_url, "/issue-photos/1",
                 f"/c/{point.qr_token}", "/production/analytics"):
        response = staff.get(path)
        assert response.status_code == 403, path
        assert evidence not in response.data
    for path in ("/api/offline/status", "/api/offline/prepare", "/api/offline/receipt/12345678-1234-4567-8abc-abcdef123456"):
        response = staff.get(path)
        assert response.status_code == 403 and response.get_json()["ok"] is False, path
    sync = staff.post("/api/offline/sync", json={})
    assert sync.status_code == 403 and sync.get_json()["ok"] is False
    for path in (f"/c/{point.qr_token}/confirm", "/devices/request", "/admin/users/create", "/safety-leave/add"):
        assert staff.post(path).status_code == 403, path
    assert staff.get("/offline-sw.js").status_code == 200
    assert db.session.scalar(select(db.func.count(Inspection.id))) == 1


def test_worker_uses_item_qr_personal_history_and_loses_session_after_admin_reset(application, seeded):
    admin, staff = application.test_client(), application.test_client()
    employee = seeded["inspector"]
    login(admin, "manager")
    change_role(admin, employee, "production_worker")
    assert admin.post("/production/qrs", data={"name": "權限測試品項"}).status_code == 303
    item = db.session.scalar(select(ProductionJob).where(ProductionJob.name == "權限測試品項"))
    job_url = f"/production/j/{item.token}"
    assert sign_in(staff, employee.username, PASSWORD, next=job_url).location == job_url
    assert staff.get("/production/qrs").status_code == 200
    print_page = staff.get(f"/production/qrs/{item.id}/print")
    assert print_page.status_code == 200 and job_url.encode() in print_page.data
    assert staff.get(job_url).status_code == 200
    assert staff.post(job_url, data=start_form(staff, job_url, planned_quantity="10.125",
                                               workers="2")).location == "/production/"
    run = db.session.scalar(select(ProductionRun).where(ProductionRun.user_id == employee.id))
    assert staff.post(job_url, data=finish_form(staff, job_url, run.id, actual_quantity="9.125",
                                                defect_quantity="0.125")).location == "/production/"
    db.session.refresh(run)
    assert (run.workers, run.actual_quantity, run.defect_quantity) == (2, Decimal("9.125"), Decimal("0.125"))
    db.session.add(ProductionRun(user_id=seeded["colleague"].id, job_id=item.id, planned_quantity=23, workers=4,
                                 started_at=run.started_at))
    db.session.commit()
    local_day = run.started_at.replace(tzinfo=timezone.utc).astimezone(TAIPEI).date().isoformat()
    with rendered_contexts(application) as rendered:
        history = staff.get("/production/history", query_string={"user_id": seeded["colleague"].id,
                            "date_from": local_day, "date_to": local_day, "job_id": item.id})
        assert history.status_code == 200
        assert [row.id for row in rendered[-1][1]["page"].items] == [run.id]
    assert staff.get("/production/analytics").status_code == 403

    reset_path = f"/admin/users/{employee.id}/reset-password"
    reset_password = PASSWORD + "reset"
    assert admin.post(reset_path, data={"expected_state": form_revision(admin, "/admin/users", reset_path),
                                       "password": reset_password}).status_code == 302
    assert urlsplit(staff.get("/production/history").location).path == "/production/login"
    assert sign_in(staff, employee.username, PASSWORD).status_code == 200
    assert urlsplit(staff.get("/production/").location).path == "/production/login"
    response = sign_in(staff, employee.username, reset_password, path="/login", next=job_url)
    assert urlsplit(response.location).path == "/production/change-password"
    fresh = reset_password + "2"
    assert "鮮沛製造報工" in staff.get("/change-password").get_data(as_text=True)
    assert staff.post("/change-password", data={"current_password": reset_password, "new_password": fresh,
                                                "confirm_password": fresh}).location == job_url
