"""Online-only loans: QR tickets, state, role boundaries and immutable snapshots."""
from datetime import timedelta
import re

import pytest
from sqlalchemy import select

from models import AuditLog, db
from scale_models import Scale, ScaleEvent, seed_scales
from scales import CHARGE, TICKET_SECONDS
from test_app import FIXED_NOW, actors_only, application, approve_browser, login


REGISTER_CODES = [
    "1-1", "1-2", "1-3", "1-4",
    "2-1", "2-2", "2-3", "2-4",
    "3-1", "3-2", "3-3", "3-4",
    "4-1", "4-2", "4-3", "4-4",
    "5-1", "5-2", "5-3", "5-4",
    "6-1", "6-2", "6-3", "6-4", "6-5",
    "7-1", "7-2", "7-3", "7-4",
    "網袋-1", "網袋-2", "網袋-3",
]


@pytest.fixture
def register(application, actors_only):
    for key in ("inspector", "colleague"):
        actors_only[key].role, actors_only[key].patrol_category = "packaging_line", None
    seed_scales(db.session.connection())
    db.session.commit()
    return actors_only, ["/scales/tag/" + item.qr_token for item in db.session.scalars(select(Scale).order_by(Scale.id))]


def connected(app, user):
    client = app.test_client()
    login(client, user.username)
    approve_browser(client, user)
    return client


def scan(client, tag):
    result = client.post("/scales/scan", data={"label": tag})
    assert result.status_code == 303 and result.location == "/scales/"
    with client.session_transaction() as state:
        return state["scale_scan"]["id"]


def submit(client, ticket, action="borrow"):
    return client.post("/scales/action", data={"ticket_id": ticket, "action": action})


def test_own_loans_scan_required_and_eight_hour_boundary(application, register, monkeypatch):
    users, tags = register
    client = connected(application, users["inspector"])
    page = client.get("/scales/").text
    assert "/scales/action" not in page and "/scales/status" not in page and "/scales/tag/" not in page
    assert "docs.google.com" not in page
    assert submit(client, "manual").status_code == 403
    assert client.get(tags[0]).status_code == 404
    assert client.get("/scales/scan").status_code == 405
    first = scan(client, tags[0])
    page = client.get("/scales/").text
    assert first in page and 'name="action" value="borrow"' in page and tags[0] not in page
    assert '<h2 id="scale-code">磅秤1-1</h2>' in page and 'class="scales-name"' not in page
    assert submit(client, first).status_code == 303
    assert submit(client, first, "return").status_code == 403
    assert submit(client, scan(client, tags[1])).status_code == 303
    page = client.get("/scales/").text
    assert "磅秤1-1" in page and "磅秤1-2" in page and "磅秤1-3" not in page
    assert ">1-1<" not in page and ">1-2<" not in page
    assert "/scales/action" not in page
    returned = FIXED_NOW + timedelta(hours=2)
    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: returned)
    ticket = scan(client, tags[0])
    page = client.get("/scales/").text
    assert 'name="action" value="return"' in page and "歸還／充電" in page
    assert submit(client, ticket, "return").status_code == 303
    assert submit(client, ticket, "return").status_code == 403
    loan, _, receipt = db.session.scalars(select(ScaleEvent).order_by(ScaleEvent.id)).all()
    assert receipt.borrowed_at == loan.created_at == FIXED_NOW.replace(tzinfo=None)
    assert receipt.charging_until == returned.replace(tzinfo=None) + timedelta(hours=8)
    assert receipt.actor_id == receipt.borrower_id == loan.actor_id
    cooling = scan(client, tags[0])
    page = client.get("/scales/").text
    assert "08:00:00" in page and "充電中" in page and "disabled" in page
    assert submit(client, cooling).status_code == 409
    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: returned + CHARGE - timedelta(microseconds=1))
    assert submit(client, cooling).status_code == 403
    last = scan(client, tags[0])
    assert "00:00:01" in client.get("/scales/").text
    assert submit(client, last).status_code == 409
    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: returned + CHARGE)
    assert submit(client, last).status_code == 303
    scale = db.session.get(Scale, loan.scale_id)
    assert scale.borrower_id == loan.actor_id and scale.charging_until is None
    assert db.session.query(ScaleEvent).count() == 4


def test_privacy_and_assisted_return_preserve_both_actors(application, register):
    users, tags = register
    owner, colleague = users["inspector"], users["colleague"]
    borrower = connected(application, owner)
    other = connected(application, colleague)
    assert submit(borrower, scan(borrower, tags[0])).status_code == 303
    assert "磅秤1-1" not in other.get("/scales/").text
    ticket = scan(other, tags[0])
    html = other.get("/scales/").text
    assert owner.display_name not in html and "借出中" in html and "代為歸還／充電" in html
    assert "確定代同事歸還 磅秤1-1 並開始充電？" in html
    assert 'name="action" value="borrow"' not in html
    assert submit(other, ticket, "borrow").status_code == 303
    assert db.session.query(ScaleEvent).count() == 1
    owner.display_name = "Updated name"
    owner.active = False
    colleague.role, colleague.ui_language = "packaging_admin", "vi"
    db.session.commit()
    board = other.get("/scales/status").text
    assert "Inspector Alpha" in board and "Đang cho mượn" in board and "Cân 1-1" in board
    assert "磅秤1-1" not in board and ">1-1<" not in board
    assert "/scales/action" not in board and "/scales/tag/" not in board and "/scales/edit" not in board
    assert f'href="{application.config["SCALE_SHEET_URL"]}"' in board and "Dữ liệu đám mây" in board
    assert "/scales/labels" not in board and "data-edit-scale" not in board
    ticket = scan(other, tags[0])
    page = other.get("/scales/").text
    assert "Trả hộ và sạc cân" in page and '<h2 id="scale-code">Cân 1-1</h2>' in page
    assert "Trả Cân 1-1 hộ Inspector Alpha" in page
    assert submit(other, ticket, "return").status_code == 303
    loan, receipt = db.session.scalars(select(ScaleEvent).order_by(ScaleEvent.id)).all()
    assert receipt.borrower_name == loan.borrower_name == "Inspector Alpha"
    assert receipt.actor_name == "Inspector Bravo" and receipt.actor_id == colleague.id
    assert receipt.borrower_id == owner.id
    board = other.get("/scales/status?panel=1").text
    assert "Đang sạc" in board and "08:00:00" in board and "Inspector Alpha" not in board


@pytest.mark.parametrize("language,borrowed,button,title,question", [
    ("vi", "Đang cho mượn", "Trả hộ và sạc cân", "Xác nhận trả cân hộ", "trả Cân 1-1 hộ đồng nghiệp"),
    ("id", "Dipinjam", "Kembalikan untuk rekan kerja dan isi daya",
     "Konfirmasi pengembalian untuk rekan kerja", "Kembalikan Timbangan 1-1 untuk rekan kerja"),
], ids=["vi", "id"])
def test_line_colleague_can_return_by_scan_without_seeing_owner(
        application, register, monkeypatch, language, borrowed, button, title, question):
    users, tags = register
    owner, colleague = users["inspector"], users["colleague"]
    colleague.ui_language = language
    db.session.commit()
    borrower = connected(application, owner)
    other = connected(application, colleague)
    assert submit(borrower, scan(borrower, tags[0])).status_code == 303
    assert "磅秤1-1" in borrower.get("/scales/").text
    assert submit(other, "manual", "return").status_code == 403
    assert other.get("/scales/status").status_code == 403
    returned = FIXED_NOW + timedelta(days=1)
    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: returned)
    ticket = scan(other, tags[0])
    page = other.get("/scales/").text
    assert borrowed in page and button in page
    assert f'data-confirm-title="{title}"' in page and question in page
    assert owner.display_name not in page and "/scales/status" not in page and "docs.google.com" not in page
    assert submit(other, ticket, "return").status_code == 303
    assert submit(other, ticket, "return").status_code == 403
    assert "磅秤1-1" not in borrower.get("/scales/").text
    loan, receipt = db.session.scalars(select(ScaleEvent).order_by(ScaleEvent.id)).all()
    assert receipt.action == "return" and receipt.borrowed_at == loan.created_at
    assert (receipt.borrower_id, receipt.borrower_username, receipt.borrower_name) == (
        owner.id, owner.username, owner.display_name)
    assert (receipt.actor_id, receipt.actor_username, receipt.actor_name) == (
        colleague.id, colleague.username, colleague.display_name)
    assert receipt.charging_until == returned.replace(tzinfo=None) + timedelta(hours=8)
    cooling = scan(other, tags[0])
    assert "08:00:00" in other.get("/scales/").text
    assert submit(other, cooling, "borrow").status_code == 409


def test_status_cards_keep_order_and_permissions_across_refreshes(application, register, monkeypatch):
    users, tags = register
    users["colleague"].role = "packaging_admin"
    db.session.commit()
    staff = connected(application, users["inspector"])
    office = connected(application, users["colleague"])
    admin = connected(application, users["manager"])
    assert submit(staff, scan(staff, tags[0])).status_code == 303
    assert submit(office, scan(office, tags[-1])).status_code == 303

    def cards(client, *, panel=False):
        response = client.get("/scales/status?panel=1" if panel else "/scales/status")
        assert response.status_code == 200
        page = response.text
        assert "data-scale-board" in page and "scales-grid" in page
        if panel:
            assert "<html" not in page and "data-qr-start" not in page
        rows = re.findall(r'<li\b[^>]*data-scale-state="([^"]+)"[^>]*>(.*?)</li>', page, re.S)
        assert len(rows) == len(REGISTER_CODES) == 32
        for code, (_, card) in zip(REGISTER_CODES, rows):
            assert card.count(f">磅秤{code}<") == 1 and f">{code}<" not in card
            assert ("data-edit-scale" in card) == (client is admin)
        return rows

    for viewer in (office, admin):
        board = cards(viewer)
        assert [state for state, _ in board] == ["borrowed"] + ["available"] * 30 + ["borrowed"]
        assert "Inspector Alpha" in board[0][1] and "12:00" in board[0][1]
        assert "Inspector Bravo" in board[-1][1] and "12:00" in board[-1][1]

    assert submit(office, scan(office, tags[-1]), "return").status_code == 303
    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: FIXED_NOW + timedelta(seconds=30))
    for viewer in (office, admin):
        board = cards(viewer, panel=True)
        state, charging = board[-1]
        assert state == "charging" and "Inspector Bravo" not in charging
        assert "data-scale-timer" in charging and "07:59:30" in charging and "20:00" in charging
        assert board[0][0] == "borrowed" and "Inspector Alpha" in board[0][1]

    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: FIXED_NOW + CHARGE)
    state, ready = cards(office, panel=True)[-1]
    assert state == "available" and "data-scale-timer" not in ready


def test_forged_replaced_expired_and_revoked_scan_tickets(application, register, monkeypatch):
    users, tags = register
    client = application.test_client()
    login(client)
    assert client.post("/scales/scan", data={"label": tags[0]}).location == "/devices"
    binding = approve_browser(client, users["inspector"])
    for value in (tags[0] + "?id=1", "/scales/tag/SC-01", "/scales/tag/1-1",
                  [tags[0], tags[0]], "https://other.test" + tags[0]):
        assert client.post("/scales/scan", data={"label": value}).status_code == 400
    assert client.post("/scales/scan", data={"label": "/scales/tag/" + "A" * 32}).status_code == 404
    old, active = scan(client, tags[0]), scan(client, tags[1])
    assert submit(client, old).status_code == 403
    assert submit(client, [active, active]).status_code == 403
    assert submit(client, active, ["borrow", "return"]).status_code == 400
    monkeypatch.setitem(application.extensions, "scales_now_utc", lambda: FIXED_NOW + timedelta(seconds=TICKET_SECONDS))
    assert submit(client, active).status_code == 403
    active = scan(client, tags[0])
    binding.status = "revoked"
    db.session.commit()
    assert submit(client, active).status_code == 403
    assert db.session.query(ScaleEvent).count() == 0


def test_csrf_is_required_on_scan_and_confirmation(application, register):
    users, tags = register
    client = connected(application, users["inspector"])
    application.config["CSRF_ENABLED"] = True
    form = re.search(r'data-scales-scan hidden>(.*?)</form>', client.get("/scales/").text, re.S)[1]
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', form)[1]
    assert client.post("/scales/scan", data={"label": tags[0]}).status_code == 400
    assert client.post("/scales/scan", data={"label": tags[0], "csrf_token": csrf}).status_code == 303
    ticket = re.search(r'name="ticket_id" value="([^"]+)"', client.get("/scales/").text)[1]
    assert submit(client, ticket).status_code == 400
    assert client.post("/scales/action", data={"ticket_id": ticket, "action": "borrow", "csrf_token": csrf}).status_code == 303
    assert db.session.query(ScaleEvent).count() == 1


def test_print_all_scale_qr_labels_ten_per_a4_sheet(application, register):
    users, tags = register
    admin = connected(application, users["manager"])
    response = admin.get("/scales/labels")
    assert response.status_code == 200 and "no-store" in response.headers["Cache-Control"]
    assert "A4" in response.text and "列印 32 張標籤" in response.text
    pages = re.findall(r'<section class="scales-sheet">(.*?)</section>', response.text, re.S)
    assert [page.count('class="scales-label"') for page in pages] == [10, 10, 10, 2]
    codes = re.findall(r'alt="([^"]+) QR Code"', response.text)
    assert codes == REGISTER_CODES
    articles = re.findall(r'<article class="scales-label">(.*?)</article>', response.text, re.S)
    assert len(articles) == 32
    for code, article in zip(REGISTER_CODES, articles):
        assert article.count(f">磅秤{code}<") == 1 and f">{code}<" not in article
        assert all(text in article for text in ("借用／歸還", "Mượn / Trả", "Pinjam / Kembalikan", "SCAN"))
    images = re.findall(r'src="data:image/png;base64,([^"]+)"', response.text)
    assert len(images) == len(set(images)) == len(tags) == len(set(tags)) == 32
    assert submit(admin, scan(admin, tags[-1])).status_code == 303
    assert "磅秤網袋-3" in admin.get("/scales/").text
    last_loan = db.session.scalar(select(ScaleEvent))
    assert (last_loan.scale_number, last_loan.scale_name) == ("網袋-3", "磅秤網袋-3")


def test_rename_preserves_tokens_and_history(application, register):
    users, tags = register
    admin = connected(application, users["manager"])
    first = db.session.scalar(select(Scale).order_by(Scale.id))
    assert submit(admin, scan(admin, tags[0])).status_code == 303
    def save(code, name):
        return admin.post("/scales/edit", data={"scale_id": first.id, "version": first.version,
                                                "code": code, "name": name}, follow_redirects=True)
    assert "磅秤編號已使用" in save("1-2", "Test").text
    assert "請勿使用控制字元" in save("", "Test").text
    assert "磅秤1-5" in save("1-5", first.name).text
    assert (first.code, first.name) == ("1-5", "磅秤1-5")
    assert "包裝甲" in save("pack-08", "包裝甲").text
    board = save("pack-09", first.name).text
    assert ">PACK-09<" in board and ">包裝甲<" in board
    assert first.code == "PACK-09" and first.name == "包裝甲" and first.borrower_id == users["manager"].id
    assert db.session.scalar(select(AuditLog.id).where(AuditLog.action == "scale_updated"))
    loan = db.session.scalar(select(ScaleEvent))
    assert (loan.scale_number, loan.scale_name) == ("1-1", "磅秤1-1")
    ticket = scan(admin, tags[0])
    page = admin.get("/scales/").text
    assert '<h2 id="scale-code">PACK-09</h2>' in page and '<p class="scales-name">包裝甲</p>' in page
    assert submit(admin, ticket, "return").status_code == 303
    assert "08:00:00" in admin.get("/scales/status").text
    assert first.borrower_id is None and first.charging_until is not None
