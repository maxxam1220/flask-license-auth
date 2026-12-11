"""Production reporting uses the Taiwan date on which each run started."""
from datetime import date, datetime, time, timedelta, timezone

from flask import abort, g, render_template, request
from sqlalchemy import func, select
from sqlalchemy.orm import joinedload

from models import TAIPEI, db
from production_models import ProductionJob, ProductionRun


def can_manage_reports(user):
    return bool(user and user.role == "admin")


def _positive_id(raw):
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 10 or not 0 < int(raw) <= 2147483647:
        abort(400, description="查詢編號無效。")
    return int(raw)


def _report_selection():
    today = datetime.now(TAIPEI).date()
    try:
        first = date.fromisoformat(request.args["date_from"]) if "date_from" in request.args else today - timedelta(days=29)
        last = date.fromisoformat(request.args["date_to"]) if "date_to" in request.args else today
        start = datetime.combine(first, time.min, TAIPEI).astimezone(timezone.utc).replace(tzinfo=None)
        stop = datetime.combine(last + timedelta(days=1), time.min, TAIPEI).astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        abort(400, description="請輸入有效的起訖日期。")
    if first > last:
        abort(400, description="開始日期必須早於或等於結束日期。")

    filters = {"date_from": first.isoformat(), "date_to": last.isoformat()}
    conditions = [ProductionRun.started_at >= start, ProductionRun.started_at < stop]
    jobs_query = select(ProductionJob.id, ProductionJob.name)
    if not can_manage_reports(g.user):
        conditions.append(ProductionRun.user_id == g.user.id)
        jobs_query = jobs_query.where(select(ProductionRun.id).where(
            ProductionRun.job_id == ProductionJob.id, ProductionRun.user_id == g.user.id).exists())
    jobs = db.session.execute(jobs_query.order_by(ProductionJob.name, ProductionJob.id)).all()
    if raw_job := request.args.get("job_id"):
        job_id = _positive_id(raw_job)
        if not any(job.id == job_id for job in jobs):
            abort(400, description="請選擇清單內的工項。")
        conditions.append(ProductionRun.job_id == job_id)
        filters["job_id"] = job_id
    return filters, conditions, jobs


def register_reports(bp):
    @bp.get("/history")
    def history():
        filters, conditions, jobs = _report_selection()
        # New runs must not shift a record onto a different page mid-query.
        if "through_id" in request.args:
            through_id = _positive_id(request.args["through_id"])
        else:
            through_id = db.session.scalar(select(func.max(ProductionRun.id)).where(*conditions))
        if through_id is not None:
            filters["through_id"] = through_id
            conditions.append(ProductionRun.id <= through_id)
        query = select(ProductionRun).where(*conditions).options(
            joinedload(ProductionRun.job), joinedload(ProductionRun.user)
        ).order_by(ProductionRun.started_at.desc(), ProductionRun.id.desc())
        page = db.paginate(query, page=_positive_id(request.args.get("page", "1")), per_page=50)
        return render_template("production/history.html", title="報工查詢", jobs=jobs,
                               filters=filters, page=page, manager=can_manage_reports(g.user))

    @bp.get("/analytics")
    def analytics():
        if not can_manage_reports(g.user):
            abort(403, description="僅限系統管理員查看製造報工分析。")
        filters, conditions, jobs = _report_selection()
        # Transfer the same upper bound to each detail link as the summary.
        through_id = db.session.scalar(select(func.max(ProductionRun.id)).where(*conditions))
        if through_id is not None:
            conditions.append(ProductionRun.id <= through_id)
        finished = ProductionRun.ended_at.is_not(None)
        report = db.session.execute(select(
            ProductionJob.id, ProductionJob.name,
            func.count(ProductionRun.id).label("runs"),
            func.count(ProductionRun.ended_at).label("finished"),
            func.sum(ProductionRun.workers).label("workers"),
            func.sum(ProductionRun.planned_quantity).label("planned"),
            func.sum(ProductionRun.actual_quantity).filter(finished).label("actual"),
            func.sum(ProductionRun.defect_quantity).filter(finished).label("defects"),
        ).select_from(ProductionRun).join(ProductionJob, ProductionJob.id == ProductionRun.job_id)
            .where(*conditions).group_by(ProductionJob.id, ProductionJob.name)
            .order_by(ProductionJob.name, ProductionJob.id)).all()
        return render_template("production/analytics.html", title="管理分析報表", jobs=jobs,
                               filters=filters, report=report, through_id=through_id,
                               runs=sum(row.runs for row in report), finished=sum(row.finished for row in report))
