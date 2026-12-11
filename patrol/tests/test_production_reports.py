from datetime import datetime
from decimal import Decimal
from html import unescape
import re

import pytest

from models import db
from production_models import ProductionJob, ProductionRun
from test_app import actors_only, application, login, rendered_contexts


DAY = {"date_from": "2026-12-10", "date_to": "2026-12-10"}


@pytest.fixture
def records(actors_only):
    worker, colleague = actors_only["inspector"], actors_only["colleague"]
    colleague.patrol_category = "general"
    colleague.general_manager_title = True
    job = ProductionJob(name="分裝測試", created_by_id=worker.id)
    other = ProductionJob(name="秤重測試", created_by_id=colleague.id)
    db.session.add_all([job, other])
    db.session.flush()

    def run(person, item, planned, workers, start, end=None, actual=None, defects=None):
        row = ProductionRun(user=person, job=item, planned_quantity=Decimal(planned), workers=workers,
                            started_at=datetime.fromisoformat(start), ended_at=datetime.fromisoformat(end) if end else None,
                            actual_quantity=Decimal(actual) if actual is not None else None,
                            defect_quantity=Decimal(defects) if defects is not None else None)
        db.session.add(row)
        return row

    midnight = run(worker, job, "12.345", 3, "2026-12-09 16:00", "2026-12-09 16:50", "8.5", ".25")
    overnight = run(colleague, job, "2.655", 2, "2026-12-10 15:45", "2026-12-10 16:15", "1.5", ".25")
    ongoing = run(worker, job, "1.5", 1, "2026-12-10 12:00")
    zero = run(colleague, other, "1", 1, "2026-12-10 08:00", "2026-12-10 08:30", "0", "0")
    run(colleague, other, "500", 1, "2026-12-09 15:59:59", "2026-12-09 18:00", "500", "10")
    run(colleague, other, "200", 1, "2026-12-10 16:00")
    db.session.commit()
    return dict(job=job, other=other, midnight=midnight, overnight=overnight, ongoing=ongoing, zero=zero)


def test_personal_history_and_privileged_routes(application, records):
    client = application.test_client()
    assert "/production/login" in client.get("/production/history").location
    login(client)
    with rendered_contexts(application) as rendered:
        response = client.get("/production/history", query_string=DAY)
        assert response.status_code == 200
        assert [row.id for row in rendered[-1][1]["page"].items] == [records["ongoing"].id, records["midnight"].id]
    html = response.get_data(as_text=True)
    assert "2026-12-10 00:00:00" in html and "12.345" in html and "進行中" in html
    assert "秤重測試" not in html
    assert client.get("/production/history", query_string={**DAY, "job_id": records["other"].id}).status_code == 400
    assert client.get("/production/analytics", query_string=DAY).status_code == 403

    login(client, "colleague")
    assert client.get("/production/analytics", query_string=DAY).status_code == 403
    with rendered_contexts(application) as rendered:
        client.get("/production/history", query_string={**DAY, "user_id": records["midnight"].user_id})
        assert {row.id for row in rendered[-1][1]["page"].items} == {records["overnight"].id, records["zero"].id}


def test_manager_summary_matches_detail_across_midnight(application, records):
    client = application.test_client()
    login(client, "manager")
    with rendered_contexts(application) as rendered:
        result = client.get("/production/analytics", query_string={**DAY, "job_id": records["job"].id})
        assert result.status_code == 200
        summary, = rendered[-1][1]["report"]
        assert (summary.runs, summary.finished, summary.workers) == (3, 2, 6)
        assert (summary.planned, summary.actual, summary.defects) == (Decimal("16.5"), Decimal("10"), Decimal(".5"))

        html = result.get_data(as_text=True)
        assert "5.00%" in html
        link = unescape(re.search(r'href="([^"]+)">查看明細</a>', html).group(1))
        assert client.get(link).status_code == 200
        page = rendered[-1][1]["page"]
        assert {row.id for row in page.items} == {records[k].id for k in ("midnight", "overnight", "ongoing")}
        assert "2026-12-11 00:15:00" in client.get(link).get_data(as_text=True)

    zero = client.get("/production/analytics", query_string={**DAY, "job_id": records["other"].id})
    assert zero.status_code == 200 and 'data-label="不良率">—</td>' in zero.get_data(as_text=True)
    assert "沒有符合條件" in client.get("/production/analytics", query_string={
        "date_from": "2026-11-01", "date_to": "2026-11-01"}).get_data(as_text=True)


def test_invalid_report_filters(application, actors_only):
    client = application.test_client()
    login(client, "manager")
    for filters in ({"date_from": "abc"}, {"date_from": "2026-12-11", "date_to": "2026-12-10"},
                    {"date_to": "9999-12-31"}, {"job_id": "abc"}, {"job_id": "999999999999999999999"}):
        for path in ("history", "analytics"):
            assert client.get(f"/production/{path}", query_string=filters).status_code == 400
