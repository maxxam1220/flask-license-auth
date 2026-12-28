"""One-time activation, only from init-db with a private, verified roster."""
import json
import re
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from migrations import MIGRATION_LOCK_ID
from models import AuditLog, User
from scale_models import SCALE_CODES, Scale, ScaleEvent, scale_name


def _require(ok):
    if not ok:
        raise ValueError("Unrecognized launch data")


def activate(engine, private_input):
    # Do not put usernames, password hashes, or exception parameters into logs.
    try:
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL lock_timeout = '10s'"))
            session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": MIGRATION_LOCK_ID})
            if session.scalar(select(AuditLog.id).where(AuditLog.action == "packaging_register_activated")):
                return "already active"
            data = json.loads(private_input)
            staff = data["accounts"]
            _require(len(staff) == 18 and len({row["username"] for row in staff}) == 18)
            _require(len({row["password_hash"] for row in staff}) == 18)
            _require(len({row["display_name"] for row in staff}) == 18)
            _require(sum(row["role"] == "packaging_supervisor" for row in staff) == 1)
            people = []
            for row in staff:
                role = row["role"]
                _require(role in ("packaging_line", "packaging_supervisor"))
                _require(re.fullmatch(r"[a-z][0-9]{9}", row["username"]))
                _require(0 < len(row["display_name"]) <= 100 and row["display_name"].isprintable())
                _require(re.fullmatch(r"scrypt:32768:8:1\$[A-Za-z0-9]{16}\$[0-9a-f]{128}", row["password_hash"]))
                people.append(User(username=row["username"], display_name=row["display_name"],
                                   password_hash=row["password_hash"], role=role, patrol_category=None,
                                   ui_language="vi" if role == "packaging_line" else "zh-Hant",
                                   active=True, must_change_password=False))
            _require(session.scalar(select(User.id).where(
                User.username.in_([u.username for u in people]) |
                User.display_name.in_([u.display_name for u in people])
            )) is None)
            scales = list(session.scalars(select(Scale).order_by(Scale.id).with_for_update()))
            _require(len(scales) == 31 and len(SCALE_CODES) == 32)
            for n, scale in enumerate(scales, 1):
                _require((scale.id, scale.code, scale.name, scale.version) ==
                         (n, f"SC-{n:02}", f"磅秤 {n:02}", {1: 5, 2: 3}.get(n, 1)))
                _require(scale.borrower_id is None)
                _require((scale.charging_until is not None) == (n in (1, 2)))
            events = list(session.scalars(select(ScaleEvent).order_by(ScaleEvent.id).with_for_update()))
            _require(len(events) == 6 and [e.submission_id for e in events] == data["test_submissions"])
            _require([(e.action, e.scale_id) for e in events] ==
                     [("borrow", 1), ("return", 1), ("borrow", 2), ("borrow", 1), ("return", 2), ("return", 1)])
            _require(all(e.actor_id == e.borrower_id == events[0].borrower_id and e.synced_at for e in events))
            _require(events[5].borrowed_at == events[3].borrowed_at and scales[0].charging_until == events[5].charging_until)
            _require(scales[1].charging_until == events[4].charging_until)
            for e in events:
                session.delete(e)
            for s, code in zip(scales, SCALE_CODES):
                s.code, s.name = code, scale_name(code)
                s.borrower_id = s.borrower_username = s.borrower_name = s.borrowed_at = s.charging_until = None
            last = SCALE_CODES[-1]
            session.add(Scale(code=last, name=scale_name(last)))
            session.add_all(people)
            session.flush()
            session.add_all(AuditLog(action="packaging_account_created", target=str(u.id), detail=u.role) for u in people)
            session.add(AuditLog(action="packaging_register_activated", target="scales",
                                 detail="32 scales, 18 new accounts, 6 verified test events removed"))
        return "32 scales, 18 new accounts, 6 test events removed"
    except Exception:
        raise RuntimeError("Packaging activation aborted. Check the register and roster.") from None
