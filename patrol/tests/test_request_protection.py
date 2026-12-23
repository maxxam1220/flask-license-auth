"""Regression checks for trusted forms, account changes and password cooldowns."""
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from werkzeug.middleware.proxy_fix import ProxyFix

import app as patrol
from auth_limits import ScanWindow, login_limits, password_limits
from models import DeviceBinding, LoginAttempt, LoginEvent, User, db
from scale_models import Scale, ScaleEvent, seed_scales
from test_app import FIXED_NOW, PASSWORD, application, actors_only, approve_browser, login


def fill_counter(limits, index=0, remaining=0):
    key, threshold = limits[index]
    stamp = FIXED_NOW.replace(tzinfo=None)
    db.session.add_all(LoginAttempt(key=key, created_at=stamp) for _ in range(threshold - remaining))
    db.session.commit()


def test_shared_login_cooldown_and_expiry(application, actors_only, monkeypatch):
    client = application.test_client()
    fill_counter(login_limits("inspector", "127.0.0.1"), remaining=1)
    assert client.post("/login", data={"username": "inspector", "password": "incorrect"}).status_code == 200
    for path in ("/login", "/production/login"):
        response = client.post(path, data={"username": "Inspector", "password": PASSWORD})
        assert response.status_code == 429 and response.headers["Retry-After"] == "900"
        assert "900 秒" in response.text
    assert not db.session.scalar(db.select(LoginEvent.id))
    assert login(client, "colleague").status_code == 302
    monkeypatch.setattr(patrol, "now_utc", lambda: FIXED_NOW + timedelta(minutes=15))
    assert login(client).location == "/dashboard"


def test_current_password_throttle_does_not_change_credentials_or_log_out(application, actors_only):
    client = application.test_client()
    user = actors_only["inspector"]
    original = user.password_hash, user.auth_version
    assert login(client).location == "/dashboard"
    fill_counter(password_limits(user.id), remaining=1)
    data = {"current_password": "incorrect", "new_password": "not-applied", "confirm_password": "not-applied"}
    assert client.post("/change-password", data=data).status_code == 200
    response = client.post("/production/change-password", data={**data, "current_password": PASSWORD})
    assert response.status_code == 429 and response.headers["Retry-After"] == "900"
    assert client.get("/dashboard").status_code == 200
    assert (user.password_hash, user.auth_version) == original


def test_admin_write_requires_recent_password_and_never_replays_body(application, actors_only, monkeypatch):
    admin = application.test_client()
    login(admin, "manager")
    target = actors_only["inspector"]
    binding = DeviceBinding(user=target, status="pending", token_hash="device-in-review")
    db.session.add(binding)
    db.session.commit()
    original = target.password_hash, target.auth_version, target.display_name
    deadline = FIXED_NOW + patrol.ADMIN_VERIFICATION_AGE
    monkeypatch.setattr(patrol, "now_utc", lambda: deadline - timedelta(seconds=1))
    assert 'href="/login?next=/admin/users"' not in admin.get("/admin/users").text
    monkeypatch.setattr(patrol, "now_utc", lambda: deadline)
    cases = [("/admin/users/create", "/admin/users"), (f"/admin/users/{target.id}/update", "/admin/users"),
             (f"/admin/users/{target.id}/reset-password", "/admin/users")]
    cases.extend((f"/admin/devices/{binding.id}/{action}", "/admin/devices")
                 for action in ("approve", "reject", "revoke"))
    for path, page in cases:
        assert f'href="/login?next={page}"' in admin.get(page).text
        rsp = admin.post(path, data={"username": "new.staff", "password": "not-applied",
                                     "role": "safety", "display_name": "new staff", "active": "on"})
        assert rsp.status_code == 303
        location = urlsplit(rsp.location)
        assert location.path == "/login" and parse_qs(location.query) == {"next": [page]}
        notice = admin.get(rsp.location)
        assert "本次變更未儲存" in notice.text and "not-applied" not in notice.text
    assert (target.password_hash, target.auth_version, target.display_name) == original
    assert binding.status == "pending" and db.session.query(User).count() == 3
    assert login(admin, "manager", next="/admin/devices").location == "/admin/devices"
    assert binding.status == "pending"
    assert admin.post(f"/admin/devices/{binding.id}/approve").status_code == 302
    assert binding.status == "approved"


def test_previous_admin_sessions_keep_read_access_until_verification(application, actors_only):
    client = application.test_client()
    login(client, "manager")
    with client.session_transaction() as state:
        state.pop("admin_verified_at")
    users = client.get("/admin/users")
    assert users.status_code == 200 and "/admin/users/create" not in users.text
    assert client.post("/admin/users/create", data={}).status_code == 303
    assert client.get("/scales/status").status_code == 200


def test_scan_burst_guard_excludes_existing_confirmations_and_other_accounts(application, actors_only):
    clock = [100.0]
    application.extensions["scan_window"] = ScanWindow(limit=1, clock=lambda: clock[0])
    seed_scales(db.session.connection())
    db.session.commit()
    scale = db.session.scalar(db.select(Scale).order_by(Scale.id))
    label = "/scales/tag/" + scale.qr_token
    admin = application.test_client()
    login(admin, "manager")
    approve_browser(admin, actors_only["manager"])
    assert admin.post("/scales/scan", data={"label": label}).status_code == 303
    with admin.session_transaction() as state:
        ticket = state["scale_scan"]["id"]
    clock[0] += 10.5
    for url, method in (("/pest/scan", "post"), ("/scales/scan", "post"),
                        ("/c/test", "get"), ("/production/j/test", "get")):
        res = getattr(admin, method)(url)
        assert res.status_code == 429 and res.headers["Retry-After"] == "50"
    assert admin.get("/scales/status?panel=1").status_code == 200
    assert admin.post("/scales/action", data={"ticket_id": ticket, "action": "borrow"}).status_code == 303
    assert db.session.query(ScaleEvent).count() == 1
    staff = application.test_client()
    login(staff, "inspector")
    assert staff.get("/c/test").status_code == 404
    clock[0] = 160.0
    assert admin.post("/pest/scan", data={"label": "/pest/check/box/1F-01"}).status_code == 303


def test_browser_origin_checks_and_unambiguous_csrf_on_writes(application, actors_only):
    client = application.test_client()
    login(client, "manager")
    application.config["CSRF_ENABLED"] = True
    with client.session_transaction() as state:
        csrf = state["csrf_token"]
    for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                    {"Origin": "https://unrelated.example.invalid"}, {"Origin": "null"}):
        for path in ("/logout", "/scales/scan", "/pest/scan", "/production/logout", "/api/offline/sync"):
            response = client.post(path, data={"csrf_token": csrf}, headers=headers)
            assert response.status_code == 403, path
            if path.startswith("/api/"):
                assert response.is_json and not response.json["ok"]
    assert client.post("/logout", data={"csrf_token": [csrf, csrf]}).status_code == 400
    assert client.post("/logout", data={"csrf_token": csrf}, headers={"X-CSRF-Token": csrf}).status_code == 400
    assert client.get("/admin/users").status_code == 200
    assert client.post("/logout", data={"csrf_token": csrf},
                       headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"}).status_code == 302


def test_small_forms_and_cookie_policy(application, actors_only):
    application.config.update(COOKIE_SECURE=True, SESSION_COOKIE_SECURE=True)
    client = application.test_client()
    result = client.post("/login", base_url="https://patrol.example.test",
                         data={"username": "manager", "password": PASSWORD},
                         headers={"Origin": "https://patrol.example.test"})
    assert result.status_code == 302
    assert all(flag in result.headers["Set-Cookie"] for flag in ("HttpOnly", "Secure", "SameSite=Lax"))
    assert result.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert result.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert result.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "no-store" in result.headers["Cache-Control"]
    for path in ("/login", "/production/login", "/scales/scan", "/pest/scan", "/admin/users/create"):
        rsp = client.post(path, base_url="https://patrol.example.test", data={"label": "a" * 33000})
        assert rsp.status_code == 413
    assert db.session.query(User).count() == 3


def test_forwarded_https_login_and_equipment_scan_from_rendered_forms(application, actors_only):
    import re

    application.config.update(COOKIE_SECURE=True, SESSION_COOKIE_SECURE=True, CSRF_ENABLED=True)
    application.wsgi_app = ProxyFix(application.wsgi_app, x_for=1, x_proto=1)
    seed_scales(db.session.connection())
    db.session.commit()
    scale = db.session.scalar(db.select(Scale).order_by(Scale.id))
    client = application.test_client()
    headers = {"X-Forwarded-Proto": "https", "Origin": "https://localhost", "Sec-Fetch-Site": "same-origin"}
    def token(page):
        return re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]
    login_page = client.get("/login", headers=headers)
    response = client.post("/login", headers=headers, data={
        "username": "manager", "password": PASSWORD, "csrf_token": token(login_page)})
    assert response.location == "/dashboard"
    approve_browser(client, actors_only["manager"])
    board = client.get("/pest", headers=headers)
    assert "掃描現場標籤" in board.text and board.text.index("qr-frame.js") < board.text.index("patrol-scanner.js")
    opened = client.post("/scales/scan", headers=headers, data={
        "label": "/scales/tag/" + scale.qr_token, "csrf_token": token(board)})
    assert opened.status_code == 303
    assert "SC-01" in client.get(opened.location, headers=headers).text
    assert db.session.query(ScaleEvent).count() == 0
