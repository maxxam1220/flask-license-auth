"""Manufacturing work orders and each employee's start/finish records."""
import secrets

from models import db, utcnow


class ProductionJob(db.Model):
    __tablename__ = "patrol_production_jobs"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False, unique=True)
    token = db.Column(db.String(64), nullable=False, unique=True, default=lambda: secrets.token_urlsafe(24))
    created_by_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class ProductionRun(db.Model):
    __tablename__ = "patrol_production_runs"

    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey("patrol_production_jobs.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    planned_quantity = db.Column(db.Numeric(15, 3), nullable=False)
    workers = db.Column(db.Integer, nullable=False)
    actual_quantity = db.Column(db.Numeric(15, 3))
    defect_quantity = db.Column(db.Numeric(15, 3))
    started_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    ended_at = db.Column(db.DateTime)
    finished_recorded_at = db.Column(db.DateTime)
    deleted_at = db.Column(db.DateTime)
    version = db.Column(db.Integer, nullable=False, default=1, server_default="1")

    __mapper_args__ = {"version_id_col": version, "version_id_generator": False}
    job = db.relationship(ProductionJob)
    user = db.relationship("User")
    __table_args__ = (
        db.CheckConstraint("planned_quantity > 0 AND workers > 0", name="production_positive_start"),
        db.CheckConstraint(
            "(ended_at IS NULL AND actual_quantity IS NULL AND defect_quantity IS NULL) OR "
            "(ended_at IS NOT NULL AND ended_at >= started_at AND actual_quantity IS NOT NULL "
            "AND defect_quantity IS NOT NULL AND defect_quantity >= 0 AND actual_quantity >= defect_quantity)",
            name="production_valid_finish"),
        db.Index("ix_production_employee_job_run", "user_id", "job_id", "id"),
        db.Index("uq_production_open_employee_job", "user_id", "job_id", unique=True,
                 sqlite_where=db.and_(ended_at.is_(None), deleted_at.is_(None)),
                 postgresql_where=db.and_(ended_at.is_(None), deleted_at.is_(None))),
    )
