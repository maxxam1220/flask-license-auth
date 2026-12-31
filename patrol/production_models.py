"""Manufacturing work orders and each employee's start/finish records."""
import secrets
from decimal import Decimal

from models import db, utcnow

KIND_LABELS = {"finished": "製成品", "semi": "半成品"}
KIND_VI = {"finished": "Thành phẩm", "semi": "Bán thành phẩm"}
KIND_OPTIONS = tuple((value, label, KIND_VI[value]) for value, label in KIND_LABELS.items())


class _ProductKind:
    # A run keeps the kind at start even when the item is later reclassified.
    kind = db.Column(db.String(16), db.CheckConstraint("kind IN ('finished', 'semi')", name="production_kind"),
                     nullable=False, default="finished", server_default="finished")

    @property
    def kind_label(self):
        return KIND_LABELS[self.kind]

    @property
    def kind_vi(self):
        return KIND_VI[self.kind]


class ProductionJob(_ProductKind, db.Model):
    __tablename__ = "patrol_production_jobs"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False, unique=True)
    token = db.Column(db.String(64), nullable=False, unique=True, default=lambda: secrets.token_urlsafe(24))
    created_by_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    deleted_at = db.Column(db.DateTime)
    output_options = db.Column(db.JSON(none_as_null=True), db.CheckConstraint(
        "output_options IS NULL OR (kind = 'semi' AND json_array_length(output_options) > 0)",
        name="production_job_options"))


class ProductionRun(_ProductKind, db.Model):
    __tablename__ = "patrol_production_runs"

    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey("patrol_production_jobs.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("patrol_users.id"), nullable=False)
    planned_quantity = db.Column(db.Numeric(15, 3), nullable=False)
    workers = db.Column(db.Integer)
    actual_quantity = db.Column(db.Numeric(15, 3))
    defect_quantity = db.Column(db.Numeric(15, 3))
    # Freeze [{name, unit}, ...] at start. SQL NULL keeps pre-v27 runs on their original workflow.
    output_options = db.Column(db.JSON(none_as_null=True))
    output_index = db.Column(db.Integer)
    output_quantity = db.Column(db.BigInteger)
    # The first line stays in output_index, output_quantity and workers.
    # Other lines use {index, quantity, workers} against the same frozen options.
    additional_outputs = db.Column(db.JSON(none_as_null=True), db.CheckConstraint(
        "additional_outputs IS NULL OR (ended_at IS NOT NULL AND output_options IS NOT NULL "
        "AND json_array_length(additional_outputs) > 0 "
        "AND json_array_length(additional_outputs) < json_array_length(output_options))",
        name="production_additional_outputs"))
    started_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    ended_at = db.Column(db.DateTime)
    # Percentage points (2.50 means 2.5%). Blank and zero have different meanings.
    loss_rate = db.Column(db.Numeric(5, 2), db.CheckConstraint(
        "loss_rate IS NULL OR (kind = 'semi' AND ended_at IS NOT NULL AND loss_rate >= 0 AND loss_rate <= 100)",
        name="production_loss_rate"))
    finished_recorded_at = db.Column(db.DateTime)
    deleted_at = db.Column(db.DateTime)
    version = db.Column(db.Integer, nullable=False, default=1, server_default="1")

    __mapper_args__ = {"version_id_col": version, "version_id_generator": False}
    job = db.relationship(ProductionJob)
    user = db.relationship("User")
    __table_args__ = (
        db.CheckConstraint(
            "planned_quantity > 0 AND ((output_options IS NOT NULL AND ended_at IS NULL AND workers IS NULL) OR "
            "((output_options IS NULL OR ended_at IS NOT NULL) AND workers IS NOT NULL AND workers > 0))",
            name="production_positive_start"),
        db.CheckConstraint(
            "(ended_at IS NULL OR ended_at >= started_at) AND ("
            "(output_options IS NULL AND output_index IS NULL AND output_quantity IS NULL AND ("
            "(ended_at IS NULL AND actual_quantity IS NULL AND defect_quantity IS NULL) OR "
            "(ended_at IS NOT NULL AND actual_quantity IS NOT NULL AND defect_quantity IS NOT NULL "
            "AND defect_quantity >= 0 AND actual_quantity >= defect_quantity))) OR "
            "(output_options IS NOT NULL AND kind = 'semi' AND json_array_length(output_options) > 0 "
            "AND actual_quantity IS NULL AND loss_rate IS NULL "
            "AND defect_quantity IS NOT NULL AND defect_quantity >= 0 AND defect_quantity <= planned_quantity AND ("
            "(ended_at IS NULL AND output_index IS NULL AND output_quantity IS NULL) OR "
            "(ended_at IS NOT NULL AND output_index IS NOT NULL AND output_index >= 0 "
            "AND output_index < json_array_length(output_options) AND output_index = CAST(output_index AS INTEGER) "
            "AND output_quantity IS NOT NULL AND output_quantity >= 0 AND output_quantity <= 999999999999 "
            "AND output_quantity = CAST(output_quantity AS BIGINT)))))",
            name="production_valid_finish"),
        db.Index("ix_production_employee_job_run", "user_id", "job_id", "id"),
        db.Index("uq_production_open_employee_job", "user_id", "job_id", unique=True,
                 sqlite_where=db.and_(ended_at.is_(None), deleted_at.is_(None)),
                 postgresql_where=db.and_(ended_at.is_(None), deleted_at.is_(None))),
    )

    @property
    def is_material(self):
        return self.output_options is not None

    @property
    def net_kg(self):
        if not self.is_material or self.planned_quantity is None or self.defect_quantity is None:
            return None
        return Decimal(str(self.planned_quantity)) - Decimal(str(self.defect_quantity))

    @property
    def yield_ratio(self):
        net = self.net_kg
        return net / Decimal(str(self.planned_quantity)) if net is not None and self.planned_quantity else None

    @property
    def _selected_output(self):
        if self.is_material and self.output_index is not None and 0 <= self.output_index < len(self.output_options):
            return self.output_options[self.output_index]
        return {}

    @property
    def output_name(self):
        return self._selected_output.get("name")

    @property
    def output_unit(self):
        return self._selected_output.get("unit")

    @property
    def output_lines(self):
        """Each completed product has its own quantity, unit and headcount."""
        if self.ended_at is None or not self.is_material:
            return []
        first = dict(index=self.output_index, quantity=self.output_quantity, workers=self.workers)
        return [dict(line, name=self.output_options[line["index"]]["name"],
                     unit=self.output_options[line["index"]]["unit"])
                for line in [first, *(self.additional_outputs or [])]]
