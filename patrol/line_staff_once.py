"""One-time insertion of the approved packaging-line additions, called only by init-db."""
import hashlib
import json
import re
import time

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from models import AuditLog, User

STAMP = "15627250f5553160421e229ce341bb83852bb982d998540ec334dcbd9a7c1142"
DONE = "packaging_line_roster_20270101"


def verify(condition):
    if not condition:
        raise ValueError("Unexpected batch or account conflict")


def import_line_staff(engine, payload):
    try:
        verify(hashlib.sha256(payload.encode("ascii")).hexdigest() == STAMP)
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL lock_timeout = '8s'"))
            session.execute(text("LOCK TABLE patrol_users IN SHARE ROW EXCLUSIVE MODE"))
            if session.scalar(select(AuditLog.id).where(AuditLog.action == DONE)):
                return "already recorded"
            batch = json.loads(payload)
            verify(time.time() < batch["expires"])
            staff = batch["staff"]
            verify(len(staff) == 8)
            for key in ("username", "display_name", "password_hash"):
                verify(len({entry[key] for entry in staff}) == 8)
            people = []
            for row in staff:
                name, login, encoded = row["display_name"], row["username"], row["password_hash"]
                verify(re.fullmatch(r"[a-z][0-9]{9}", login))
                verify(0 < len(name) <= 100 and name.isprintable() and not re.search(r"\s", name))
                verify(re.fullmatch(r"scrypt:32768:8:1\$[A-Za-z0-9]{16}\$[0-9a-f]{128}", encoded))
                people.append(User(username=login, display_name=name, role="packaging_line",
                                   password_hash=encoded, ui_language="vi", patrol_category=None,
                                   active=True, must_change_password=False))
            existing = session.execute(select(User.username, User.display_name))
            accounts = {p.username for p in people}
            names = {p.display_name for p in people}
            for username, display_name in existing:
                verify(username.strip().lower() not in accounts and "".join(display_name.split()) not in names)
            session.add_all(people)
            session.flush()
            session.add_all(AuditLog(action="packaging_account_created", target=str(p.id),
                                     detail="packaging_line; vi; " + DONE) for p in people)
            session.add(AuditLog(action=DONE, target="packaging_line", detail="8 new accounts"))
        return "8 new accounts"
    except Exception:
        raise RuntimeError("Packaging staff import cancelled. Verify the roster before retrying.") from None
