"""Pest checks and the private photo upload queue."""
from models import db, utcnow


class PestStation(db.Model):
    """Site additions to the original, fixed equipment register."""
    __tablename__ = "patrol_pest_stations"
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(8), nullable=False)
    code = db.Column(db.String(24), nullable=False)
    location = db.Column(db.String(20), nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        db.UniqueConstraint("kind", "code", name="uq_pest_station_kind_code"),
        db.CheckConstraint("kind IN ('box', 'lamp', 'bait')", name="pest_station_type"),
    )


class PestRecord(db.Model):
    __tablename__ = "patrol_pest_records"
    id = db.Column(db.Integer, primary_key=True)
    submission_id = db.Column(db.String(36), unique=True, nullable=False)
    kind = db.Column(db.String(8), nullable=False)
    code = db.Column(db.String(24), nullable=False)
    location = db.Column(db.String(32), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False, index=True)
    inspector = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    answers = db.Column(db.JSON, nullable=False)
    note = db.Column(db.Text, nullable=False, default="")
    synced_at = db.Column(db.DateTime)
    retry_at = db.Column(db.DateTime)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    photos = db.relationship("PestPhoto", order_by="PestPhoto.id", back_populates="record")
    __table_args__ = (
        db.CheckConstraint("kind IN ('box', 'lamp', 'bait')", name="pest_equipment_type"),
        db.Index("ix_pest_sync_due", "synced_at", "retry_at", "id"),
    )


class PestPhoto(db.Model):
    __tablename__ = "patrol_pest_photos"
    id = db.Column(db.Integer, primary_key=True)
    record_id = db.Column(db.Integer, db.ForeignKey("patrol_pest_records.id"), nullable=False, index=True)
    record = db.relationship("PestRecord", back_populates="photos")
    # Reserve the Drive ID before sending bytes. It survives a lost upload response.
    drive_id = db.Column(db.String(160), unique=True)
    size_bytes = db.Column(db.Integer, nullable=False)
    data = db.deferred(db.Column(db.LargeBinary))
    __table_args__ = (
        db.CheckConstraint("data IS NOT NULL OR drive_id IS NOT NULL", name="pest_photo_has_source"),
    )
