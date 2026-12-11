from urllib.parse import parse_qs, urlsplit

from models import db
from production_models import ProductionJob
from test_app import PASSWORD, actors_only, application


def test_independent_entry_and_shared_login(application, actors_only):
    client = application.test_client()
    patrol = client.get("/login")
    entry = client.get("/production/", follow_redirects=True)
    assert "登入巡檢系統" in patrol.text and "鮮沛" not in patrol.text
    assert "登入製造報工系統" in entry.text and "鮮沛股份有限公司" in entry.text
    assert 'action="/production/login"' in entry.text
    assert 'src="/static/offline.js' not in entry.text
    assert entry.headers["Permissions-Policy"].startswith("camera=()")

    worker = actors_only["inspector"]
    item = ProductionJob(name="小包裝", created_by_id=worker.id)
    db.session.add(item)
    db.session.commit()
    target = "/production/j/" + item.token
    route = client.get(target)
    assert urlsplit(route.location).path == "/production/login"
    assert parse_qs(urlsplit(route.location).query)["next"] == [target]
    saved = client.post("/production/login", data={"username": "inspector", "password": PASSWORD, "next": target})
    assert saved.location == target
    assert client.get(target).headers["Permissions-Policy"].startswith("camera=(self)")
    assert client.get("/ready").status_code == 200
    assert client.get("/production/analytics").status_code == 403
    assert client.get("/production/missing").status_code == 404
    assert "返回製造報工" in client.get("/production/missing").text
    assert client.post("/production/logout").location == "/production/login"
    assert urlsplit(client.get("/ready").location).path == "/login"


def test_password_change_preserves_scanned_job(application, actors_only):
    user = actors_only["inspector"]
    user.must_change_password = True
    item = ProductionJob(name="分裝", created_by_id=user.id)
    db.session.add(item)
    db.session.commit()
    client = application.test_client()
    job = "/production/j/" + item.token
    result = client.post("/production/login", data={"username": user.username, "password": PASSWORD, "next": job})
    assert result.location == "/production/change-password"
    form = client.get(result.location)
    assert 'action="/production/change-password"' in form.text and 'value="' + job + '"' in form.text
    result = client.post(result.location, data={"current_password": PASSWORD, "new_password": "New-pass-123",
                         "confirm_password": "New-pass-123", "next": job})
    assert result.location == job
    assert client.get(job).status_code == 200


def test_csrf_and_safe_destination_stay_in_manufacturing(application, actors_only):
    application.config["CSRF_ENABLED"] = True
    guest = application.test_client()
    expired = guest.post("/production/login", data={"username": "inspector", "password": PASSWORD})
    assert expired.status_code == 400 and "登入製造報工系統" in expired.text
    guest.get("/production/login")
    with guest.session_transaction() as s:
        csrf_token = s["csrf_token"]
    result = guest.post("/production/login", data={"username": "inspector", "password": PASSWORD,
                        "csrf_token": csrf_token, "next": "/dashboard"})
    assert result.location == "/production/"
    assert guest.post("/production/qrs", data={"name":"測試"}).status_code == 400
    assert guest.post("/production/logout").status_code == 400
    assert guest.get("/production/history").status_code == 200
