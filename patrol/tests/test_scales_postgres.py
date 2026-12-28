"""Scale migration and competing mobile sessions in an isolated local PostgreSQL schema."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import inspect, select

from app import hash_device_token
from migrations import LATEST_VERSION, upgrade_schema
from models import DeviceBinding, SchemaVersion, User, db
from scale_models import Scale, ScaleEvent
from scales import CHANGED
from test_postgres_features import postgres_app
from test_scales import REGISTER_CODES


def test_postgres_v24_adds_only_scale_tables_and_initializes_labels_once(postgres_app):
    with postgres_app.app_context():
        with db.engine.begin() as connection:
            ScaleEvent.__table__.drop(connection)
            Scale.__table__.drop(connection)
            connection.execute(SchemaVersion.__table__.insert().values(version=24))
            original = connection.scalar(User.__table__.insert().values(
                username="existing", role="inspector", display_name="原巡檢員",
                password_hash="fixture", patrol_category="general").returning(User.id))
            before = set(inspect(connection).get_table_names())

        assert upgrade_schema(db.engine) == LATEST_VERSION
        assert set(inspect(db.engine).get_table_names()) == before | {"patrol_scales", "patrol_scale_events"}
        assert db.session.get(User, original).display_name == "原巡檢員"
        assert db.session.get(SchemaVersion, LATEST_VERSION)
        items = db.session.scalars(select(Scale).order_by(Scale.id)).all()
        assert [(item.code, item.name) for item in items] == [(code, f"磅秤{code}") for code in REGISTER_CODES]
        labels = [item.qr_token for item in items]
        assert len(set(labels)) == 32 and all(len(token) == 32 for token in labels)
        items[0].code, items[0].name = "CUSTOM", "包裝線甲"
        db.session.commit()
        db.session.remove()

        assert upgrade_schema(db.engine) == LATEST_VERSION
        items = db.session.scalars(select(Scale).order_by(Scale.id)).all()
        assert [item.qr_token for item in items] == labels
        assert (items[0].code, items[0].name) == ("CUSTOM", "包裝線甲")
        assert db.session.scalar(select(ScaleEvent.id)) is None


def test_postgres_v25_appends_21_scales_once(postgres_app):
    with postgres_app.app_context():
        db.session.add(SchemaVersion(version=25))
        db.session.add_all(Scale(code=f"SC-{n:02}", name=f"磅秤 {n:02}") for n in range(1, 11))
        db.session.commit()
        rows = select(Scale.__table__).order_by(Scale.id)
        original = db.session.execute(rows).all()
        db.session.remove()

        assert upgrade_schema(db.engine) == LATEST_VERSION
        expanded = db.session.execute(rows).all()
        assert expanded[:10] == original
        assert [(r.code, r.name) for r in expanded] == [
            (f"SC-{n:02}", f"磅秤 {n:02}") for n in range(1, 32)
        ]
        assert len({r.qr_token for r in expanded}) == 31
        db.session.remove()
        assert upgrade_schema(db.engine) == LATEST_VERSION
        assert db.session.execute(rows).all() == expanded


def _devices(app, *roles):
    with app.app_context():
        scale = Scale(code="TEST", name="測試秤")
        db.session.add(scale)
        clients = {}
        for index, role in enumerate(roles):
            user = User(username=f"staff{index}", display_name=f"包裝 {index}", role=role,
                        password_hash="fixture", must_change_password=False)
            secret = uuid4().hex
            db.session.add(DeviceBinding(user=user, status="approved", token_hash=hash_device_token(secret)))
            db.session.flush()
            client = app.test_client()
            with client.session_transaction() as session:
                session.update(user_id=user.id, auth_version=user.auth_version, csrf_token=uuid4().hex)
            client.set_cookie("patrol_device", secret)
            clients[user.id] = client
        db.session.commit()
        return clients, scale.id, f"/scales/tag/{scale.qr_token}"


def _scan(client, label):
    assert client.post("/scales/scan", data={"label": label}).status_code == 303
    with client.session_transaction() as session:
        return session["scale_scan"]


def _submit(client, ticket, action):
    response = client.post("/scales/action", data={"ticket_id": ticket["id"], "action": action})
    assert response.status_code == 303
    with client.session_transaction() as session:
        assert "scale_scan" not in session
        category, message = session["_flashes"][-1]
        if category != "success":
            assert (category, message) == ("info", CHANGED)
        return category


def _compete(first, second, label, version, action):
    clients = [first, second]
    tickets = [_scan(client, label) for client in clients]
    assert [ticket["version"] for ticket in tickets] == [version, version]
    barrier = Barrier(2)

    def submit(client, ticket):
        barrier.wait(timeout=10)
        return _submit(client, ticket, action)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit, client, ticket) for client, ticket in zip(clients, tickets)]
        outcomes = [future.result(timeout=30) for future in futures]
    assert sorted(outcomes) == ["info", "success"]
    return tickets[outcomes.index("success")]


@pytest.mark.parametrize("third_role", ["packaging_admin", "packaging_line"],
                         ids=["owner-and-office", "two-line-coworkers"])
def test_postgres_concurrent_borrow_then_return_only_record_each_winner(postgres_app, third_role):
    clients, scale_id, label = _devices(postgres_app, "packaging_line", "packaging_line", third_role)
    first, second, third = clients.values()
    borrowed = _compete(first, second, label, 1, "borrow")
    owner = borrowed["user"]
    with postgres_app.app_context():
        scale = db.session.get(Scale, scale_id)
        assert scale.version == 2 and scale.borrower_id == owner and scale.charging_until is None
        event, = db.session.scalars(select(ScaleEvent)).all()
        assert (event.submission_id, event.action) == (borrowed["id"], "borrow")
        assert event.actor_id == event.borrower_id == owner
        assert event.synced_at is None

    if third_role == "packaging_line":
        # The other loan contender and the third user both scan on behalf of the owner.
        returners = [client for uid, client in clients.items() if uid != owner]
    else:
        returners = [clients[owner], third]
    returned = _compete(*returners, label, 2, "return")
    with postgres_app.app_context():
        scale = db.session.get(Scale, scale_id)
        assert scale.version == 3 and scale.borrower_id is None and scale.borrowed_at is None
        assert scale.borrower_username is None and scale.borrower_name is None
        loan, receipt = db.session.scalars(select(ScaleEvent).order_by(ScaleEvent.id)).all()
        assert (receipt.submission_id, receipt.action) == (returned["id"], "return")
        assert receipt.actor_id == returned["user"] and receipt.borrower_id == owner
        assert (receipt.borrower_username, receipt.borrower_name) == (loan.borrower_username, loan.borrower_name)
        actor = db.session.get(User, returned["user"])
        assert (receipt.actor_username, receipt.actor_name) == (actor.username, actor.display_name)
        if third_role == "packaging_line":
            assert actor.role == "packaging_line" and actor.id != owner
        assert receipt.borrowed_at == loan.created_at
        assert scale.charging_until == receipt.charging_until == receipt.created_at + timedelta(hours=8)


def test_postgres_edited_available_scale_invalidates_prior_scan(postgres_app):
    clients, scale_id, label = _devices(postgres_app, "packaging_line", "admin")
    line, admin = clients.values()
    prior = _scan(line, label)
    response = admin.post("/scales/edit", data={"scale_id": scale_id, "version": prior["version"],
                                                "code": "EDITED", "name": "新名稱"})
    assert response.status_code == 303
    assert _submit(line, prior, "borrow") == "info"
    with postgres_app.app_context():
        scale = db.session.get(Scale, scale_id)
        assert scale.code == "EDITED" and scale.version == prior["version"] + 1
        assert scale.borrower_id is None and db.session.scalar(select(ScaleEvent.id)) is None

    assert _submit(line, _scan(line, label), "borrow") == "success"
    with postgres_app.app_context():
        event, = db.session.scalars(select(ScaleEvent)).all()
        assert (event.scale_number, event.scale_name) == ("EDITED", "新名稱")
