"""Current scale allocation and a transactional, append-only loan history."""
import secrets
from uuid import uuid4

from sqlalchemy import select

from models import db, utcnow


class Scale(db.Model):
    __tablename__ = "patrol_scales"
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(30), unique=True, nullable=False)
    name = db.Column(db.String(80), nullable=False)
    # Labels survive renames. Never expose a token in a list or in a GET URL.
    qr_token = db.Column(db.String(32), unique=True, nullable=False, default=lambda: secrets.token_urlsafe(24))
    version = db.Column(db.Integer, nullable=False, default=1)
    __mapper_args__ = {"version_id_col": version}
    borrower_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), index=True)
    borrower_name = db.Column(db.String(100))
    borrower_username = db.Column(db.String(80))
    borrowed_at = db.Column(db.DateTime)
    charging_until = db.Column(db.DateTime)
    __table_args__ = (
        db.CheckConstraint(
            "(borrower_id IS NULL AND borrower_name IS NULL AND borrower_username IS NULL AND borrowed_at IS NULL) OR "
            "(borrower_id IS NOT NULL AND borrower_name IS NOT NULL AND borrower_username IS NOT NULL "
            "AND borrowed_at IS NOT NULL AND charging_until IS NULL)", name="patrol_scale_consistent_loan"),
    )


class ScaleEvent(db.Model):
    __tablename__ = "patrol_scale_events"
    id = db.Column(db.Integer, primary_key=True)
    submission_id = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid4()))
    action = db.Column(db.String(6), nullable=False)
    scale_id = db.Column(db.Integer, db.ForeignKey("patrol_scales.id"), nullable=False, index=True)
    # Snapshots keep the original identities and equipment details even after edits.
    scale_number = db.Column(db.String(30), nullable=False)
    scale_name = db.Column(db.String(80), nullable=False)
    borrower_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    borrower_username = db.Column(db.String(80), nullable=False)
    borrower_name = db.Column(db.String(100), nullable=False)
    actor_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    actor_username = db.Column(db.String(80), nullable=False)
    actor_name = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    borrowed_at = db.Column(db.DateTime, nullable=False)
    charging_until = db.Column(db.DateTime)
    synced_at = db.Column(db.DateTime)
    retry_at = db.Column(db.DateTime)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    __table_args__ = (
        db.CheckConstraint(
            "(action = 'borrow' AND charging_until IS NULL) OR "
            "(action = 'return' AND charging_until IS NOT NULL)", name="patrol_scale_event_kind"),
        db.Index("ix_patrol_scale_sync", "synced_at", "retry_at", "id"),
    )


# Column order of the packaging equipment register, including a fifth scale
# on line 6 and three separate units for mesh bags.
SCALE_CODES = tuple(
    f"{line}-{position}"
    for line, count in (("1", 4), ("2", 4), ("3", 4), ("4", 4),
                        ("5", 4), ("6", 5), ("7", 4), ("網袋", 3))
    for position in range(1, count + 1)
)


def scale_name(code):
    return f"磅秤{code}"


def seed_scales(connection):
    """Initialize an empty register once. Renaming a scale must never recreate it."""
    if connection.scalar(select(Scale.id).limit(1)) is None:
        connection.execute(Scale.__table__.insert(), [
            {"code": code, "name": scale_name(code)} for code in SCALE_CODES
        ])
