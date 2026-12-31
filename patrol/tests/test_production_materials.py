"""KG input, frozen product choices, and safe retirement of shared QR codes."""
from datetime import datetime
from decimal import Decimal
import json
import re

import pytest
from sqlalchemy import select

import production
from models import AuditLog, db
from production_materials import options_revision
from production_models import ProductionJob, ProductionRun
from test_app import application  # noqa: F401
from test_production_flow import finish_form, start_form
from test_production_kind import LATER, QRS, START, account, begin, create, scan, worker  # noqa: F401
from test_production_maintenance import edit_fields, path


OPTIONS = [{"name": "桑葚汁", "unit": "瓶"}, {"name": "桑葚肉", "unit": "包"}]
DAY = {"date_from": "2026-12-14", "date_to": "2026-12-14"}


@pytest.fixture
def material(worker):
    fields = dict(kind="semi", name="桑葚", output_name=["桑葚汁", "桑葚肉"], output_unit=["瓶", "包"])
    assert worker.post(QRS, data=fields).status_code == 303
    job = db.session.scalars(select(ProductionJob)).one()
    assert job.kind == "semi" and job.output_options == OPTIONS
    return job


def original(job):
    return dict(original_name=job.name, original_kind=job.kind,
                original_options=options_revision(job.id, job.output_options))


def kg_start(client, url):
    fields = start_form(client, url)
    del fields["planned_quantity"], fields["workers"]
    return dict(fields, input_kg="12.500", defect_kg="0.125")


def kg_finish(client, url, run):
    # A single selection from a page loaded before the checkbox rollout.
    fields = finish_request(client, url, run)
    return dict(fields, workers="5", output_index="1", output_quantity="26")


def finish_request(client, url, run):
    fields = finish_form(client, url, run.id)
    del fields["actual_quantity"], fields["defect_quantity"]
    return fields


def both_products(fields):
    return dict(fields, output_index=["0", "1"], output_quantity_0="44", workers_0="2",
                output_quantity_1="8", workers_1="3")


def output_controls(page):
    assert not re.search(r'<select\b[^>]*\bname="output_index"', page)
    return re.findall(r'<input\b[^>]*\bname="output_index"[^>]*>', page)


def kg_edit(client, run):
    fields = edit_fields(client, run)
    for key in ("planned_quantity", "actual_quantity", "defect_quantity", "workers"):
        fields.pop(key, None)
    return dict(fields, expected_kind="semi", expected_options=options_revision(run.job_id, run.output_options),
                input_kg="10", defect_kg="0.25")


def test_mapping_required_and_validated_on_creation_and_edit(worker):
    for fields in ({}, dict(output_name="果汁"), dict(output_unit="瓶"),
                   dict(output_name=["果汁", "果肉"], output_unit="瓶"),
                   dict(output_name=["果汁", " 果汁 "], output_unit=["瓶", "瓶"]),
                   dict(output_name=" ", output_unit="瓶"), dict(output_name="果汁", output_unit=""),
                   dict(output_name="果汁", output_unit="瓶" * 13), dict(output_name="汁" * 161, output_unit="瓶"),
                   dict(output_name=[str(n) for n in range(13)], output_unit=["瓶"] * 13)):
        assert worker.post(QRS, data=dict(name="原料", kind="semi", **fields)).status_code == 422
    assert worker.post(QRS, data=dict(name="製成品", kind="finished", output_name="果汁",
                                      output_unit="瓶")).status_code == 422
    assert db.session.scalar(select(ProductionJob)) is None
    job = create(worker, "finished", "雞肉片")
    url = f"{QRS}/{job.id}/edit"
    fields = dict(original(job), kind="semi", name=job.name)
    assert worker.post(url, data=fields).status_code == 422
    assert worker.post(url, data=dict(fields, output_name=" 咖哩雞調理包 ", output_unit="包")).status_code == 303
    db.session.refresh(job)
    assert job.output_options == [{"name": "咖哩雞調理包", "unit": "包"}]
    run = begin(worker, job)
    page = worker.get(scan(job)).text
    control, = output_controls(page)
    assert 'type="hidden"' in control and 'value="0"' in control
    assert 'name="workers"' in page and 'name="output_quantity"' in page
    assert worker.post(scan(job), data=dict(kg_finish(worker, scan(job), run), output_index="0")).status_code == 303
    db.session.refresh(run)
    assert (run.output_name, run.output_unit) == ("咖哩雞調理包", "包")


def test_material_start_and_finish_fields_validation_and_replays(worker, material, application):
    url = scan(material)
    page = worker.get(url).text
    assert 'name="input_kg"' in page and 'name="defect_kg"' in page
    for key in ("workers", "planned_quantity", "output_quantity", "loss_rate"):
        assert f'name="{key}"' not in page
    start = kg_start(worker, url)
    changed = application.extensions["production_sheet_changed"]
    changed.clear()
    for invalid in (dict(input_kg="0"), dict(input_kg="1.0001"), dict(input_kg="NaN"),
                    dict(input_kg=["12", "3"]), dict(defect_kg="13"), dict(defect_kg="-1"),
                    dict(defect_kg="2.5%"), dict(defect_kg=""), dict(workers="5"),
                    dict(output_quantity="2"), dict(output_quantity_0="2"), dict(workers_1="2"),
                    dict(planned_quantity="20"), dict(loss_rate="0")):
        assert worker.post(url, data=dict(start, **invalid)).status_code == 422, invalid
    assert db.session.scalar(select(ProductionRun)) is None and not changed.is_set()
    assert worker.post(url, data=start).location == "/production/" and changed.is_set()
    assert worker.post(url, data=start).location == url
    run = db.session.scalars(select(ProductionRun)).one()
    assert run.is_material and run.output_options == OPTIONS
    assert (run.started_at, run.net_kg, run.yield_ratio) == (START, Decimal("12.375"), Decimal("0.99"))
    assert run.workers is run.output_name is run.actual_quantity is run.loss_rate is None
    page = worker.get(url).text
    controls = output_controls(page)
    assert len(controls) == 2
    for i, control in enumerate(controls):
        assert 'type="checkbox"' in control and f'value="{i}"' in control and "checked" not in control
    for key in ("workers_0", "workers_1", "output_quantity_0", "output_quantity_1"):
        field, = re.findall(fr'<input\b[^>]*name="{key}"[^>]*>', page)
        assert "disabled" in field
    for key in ("input_kg", "defect_kg", "actual_quantity", "defect_quantity", "loss_rate"):
        assert f'name="{key}"' not in page
    assert "Nước dâu tằm" in page and "Thịt quả dâu tằm" in page
    finish = kg_finish(worker, url, run)
    changed.clear()
    for invalid in (dict(workers="0"), dict(workers="1.5"), dict(workers=""),
                    dict(output_index=""), dict(output_index=["1", "0"]), dict(output_index="-1"),
                    dict(output_index="2"), dict(output_quantity="1.5"), dict(output_quantity=""),
                    dict(output_quantity="-1"), dict(output_quantity="1000000000000"),
                    dict(output_quantity=["2", "1"]), dict(input_kg="1"), dict(loss_rate="0")):
        assert worker.post(url, data=dict(finish, **invalid)).status_code == 422, invalid
    db.session.refresh(run)
    assert run.ended_at is run.workers is run.output_quantity is None and not changed.is_set()
    assert worker.post(url, data=finish).location == "/production/" and changed.is_set()
    assert worker.post(url, data=dict(finish, workers="9")).location == url
    db.session.refresh(run)
    assert (run.workers, run.output_quantity, run.output_name, run.output_unit) == (5, 26, "桑葚肉", "包")
    assert run.actual_quantity is run.loss_rate is None
    assert run.additional_outputs is None
    assert run.output_lines == [dict(index=1, name="桑葚肉", unit="包", quantity=26, workers=5)]
    history = worker.get("/production/history", query_string=DAY).text
    for value in ("12.375", "99.00%", "桑葚肉", "Thịt quả dâu tằm", "26 包"):
        assert value in history


def test_both_products_finish_atomically_and_edit_independently(worker, material, application):
    url = scan(material)
    run = begin(worker, material)
    request = finish_request(worker, url, run)
    # The order of submitted indices must never swap the pairs of quantities and headcounts.
    finish = dict(both_products(request), output_index=["1", "0"])
    changed = application.extensions["production_sheet_changed"]
    changed.clear()
    assert worker.post(url, data=finish).location == "/production/" and changed.is_set()
    changed.clear()
    assert worker.post(url, data=dict(finish, workers_1="9")).location == url
    assert not changed.is_set()
    db.session.refresh(run)
    assert db.session.scalars(select(ProductionRun)).one().id == run.id
    assert (run.output_index, run.output_quantity, run.workers) == (0, 44, 2)
    assert run.additional_outputs == [dict(index=1, quantity=8, workers=3)]
    assert run.output_lines == [dict(index=0, name="桑葚汁", unit="瓶", quantity=44, workers=2),
                                dict(index=1, name="桑葚肉", unit="包", quantity=8, workers=3)]
    edit = path(run, "edit")
    page = worker.get(edit).text
    selected = output_controls(page)
    assert len(selected) == 2 and all("checked" in control for control in selected)
    for name in ("workers_0", "workers_1", "output_quantity_0", "output_quantity_1"):
        field, = re.findall(fr'<input\b[^>]*name="{name}"[^>]*>', page)
        assert f'value="{finish[name]}"' in field and "required" in field and "disabled" not in field
    correction = dict(both_products(kg_edit(worker, run)), input_kg="12.345", defect_kg="0",
                      output_quantity_1="7", workers_1="4")
    assert worker.post(edit, data=dict(correction, workers_1="")).status_code == 422
    db.session.refresh(run)
    assert run.additional_outputs == [dict(index=1, quantity=8, workers=3)] and not changed.is_set()
    assert worker.post(edit, data=correction).status_code == 303 and changed.is_set()
    assert worker.post(edit, data=correction).status_code == 409
    db.session.refresh(run)
    assert run.additional_outputs == [dict(index=1, quantity=7, workers=4)]
    assert (run.output_quantity, run.workers) == (44, 2)
    assert (run.net_kg, run.yield_ratio) == (Decimal("12.345"), Decimal("1"))
    assert run.finished_recorded_at == run.ended_at == START
    # Remove the first selection. The fruit is now the only output, not a duplicate extra line.
    fruit = dict(kg_edit(worker, run), input_kg="12.345", defect_kg="0",
                 output_index="1", output_quantity_1="7", workers_1="4")
    assert worker.post(edit, data=fruit).status_code == 303
    db.session.refresh(run)
    assert run.additional_outputs is None
    assert run.output_lines == [dict(index=1, name="桑葚肉", unit="包", quantity=7, workers=4)]
    first, second = output_controls(worker.get(edit).text)
    assert "checked" not in first and "checked" in second
    log = db.session.scalars(select(AuditLog).filter_by(action="production_run_edited")
                             .order_by(AuditLog.id.desc())).first()
    detail = json.loads(log.detail)
    assert detail["before"]["additional_outputs"] == [dict(index=1, quantity=7, workers=4)]
    assert detail["after"]["additional_outputs"] is None


def test_output_validation_never_stores_a_partial_batch(worker, material, application):
    url = scan(material)
    run = begin(worker, material)
    request = finish_request(worker, url, run)
    finish = both_products(request)
    changed = application.extensions["production_sheet_changed"]
    changed.clear()
    assert worker.post(url, data=request).status_code == 422
    # Validation errors must preserve both choices and the correctly entered amounts.
    retry = worker.post(url, data=dict(finish, workers_1=""))
    assert retry.status_code == 422
    first, second = output_controls(retry.text)
    assert "checked" in first and "checked" in second
    assert re.search(r'<input\b(?=[^>]*name="output_quantity_1")(?=[^>]*value="8")', retry.text)
    for key in ("output_quantity_0", "workers_0", "output_quantity_1", "workers_1"):
        partial = {name: value for name, value in finish.items() if name != key}
        assert worker.post(url, data=partial).status_code == 422, key
    for invalid in (dict(output_index="0"), dict(output_index=["0", "0"]), dict(output_index=["0", "2"]),
                    dict(output_quantity_1="1.5"), dict(output_quantity_1="-1"), dict(output_quantity_0=""),
                    dict(output_quantity_1="1000000000000"), dict(output_quantity_1=["2", "3"]),
                    dict(workers_1=["1", "2"]), dict(workers_0="0"), dict(workers_1="1.5"),
                    dict(workers_1="2147483648"), dict(additional_outputs="[]"), dict(workers_2="1"),
                    dict(output_quantity_2="1"), dict(workers="4"), dict(output_quantity="33"),
                    dict(loss_rate="0"), dict(input_kg="1")):
        assert worker.post(url, data=dict(finish, **invalid)).status_code == 422, invalid
    db.session.refresh(run)
    assert run.ended_at is None and run.output_lines == [] and not changed.is_set()
    # A checked single output on the new form needs no fields for the other product.
    juice = dict(request, output_index="0", output_quantity_0="12", workers_0="2")
    assert worker.post(url, data=juice).location == "/production/" and changed.is_set()
    db.session.refresh(run)
    assert run.output_lines == [dict(index=0, name="桑葚汁", unit="瓶", quantity=12, workers=2)]
    assert worker.post(path(run, "edit"), data=both_products(kg_edit(worker, run))).status_code == 303
    db.session.refresh(run)
    assert len(run.output_lines) == 2


def test_stale_scan_and_frozen_options_survive_overdue_finish(worker, material, application, monkeypatch):
    url = scan(material)
    peer = account(application, "peer")
    unseen = kg_start(peer, url)
    other = create(worker, "finished", "便當")
    run = begin(worker, material)
    edit = f"{QRS}/{material.id}/edit"
    fields = dict(original(material), name=material.name, kind="semi", output_name="果醬", output_unit="罐")
    assert peer.post(edit, data=fields).status_code == 403
    assert worker.post(edit, data=dict(fields, original_options="wrong")).status_code == 409
    assert worker.post(edit, data=fields).status_code == 303
    assert worker.post(edit, data=fields).status_code == 409
    assert peer.post(url, data=unseen).location == "/production/"
    assert db.session.scalars(select(ProductionRun)).one().id == run.id
    monkeypatch.setattr(production, "utcnow", lambda: LATER)
    for source in ("/production/", scan(other), url):
        page = worker.get(source).text
        assert 'name="actual_end_time"' in page and "2026-12-14" in page and "桑葚肉" in page
        assert 'name="start_revision"' not in page
    finish = both_products(finish_request(worker, scan(other), run))
    assert worker.post(scan(other), data=finish).location == url
    assert worker.post(url, data=finish).status_code == 422
    assert worker.post(url, data=dict(finish, actual_end_time="10:14")).status_code == 422
    assert worker.post(url, data=dict(finish, actual_end_time="12:15")).location == "/production/"
    db.session.refresh(run)
    assert (run.ended_at, run.finished_recorded_at) == (datetime(2026, 12, 14, 4, 15), LATER)
    assert [(line["name"], line["unit"], line["workers"]) for line in run.output_lines] == [
        ("桑葚汁", "瓶", 2), ("桑葚肉", "包", 3)]
    next_run = begin(worker, material, run.id)
    assert next_run.output_options == [{"name": "果醬", "unit": "罐"}]
    assert next_run.id != run.id


def test_edit_material_requires_owner_and_current_revision(worker, material, application):
    url = scan(material)
    run = begin(worker, material)
    stale_finish = kg_finish(worker, url, run)
    edit = path(run, "edit")
    fields = kg_edit(worker, run)
    peer = account(application, "peer")
    assert peer.post(edit, data=fields).status_code == 404
    for invalid in (dict(expected_options="stale"), dict(defect_kg="12"), dict(workers="1"), dict(output_index="1"),
                    dict(workers_0="1"), dict(output_quantity_1="8")):
        assert worker.post(edit, data=dict(fields, **invalid)).status_code == 422, invalid
    assert worker.post(edit, data=fields).status_code == 303
    assert worker.post(edit, data=fields).status_code == 409
    assert worker.post(url, data=stale_finish).location == url
    db.session.refresh(run)
    assert (run.net_kg, run.yield_ratio, run.workers, run.ended_at) == (Decimal("9.75"), Decimal("0.975"), None, None)
    assert worker.post(url, data=kg_finish(worker, url, run)).status_code == 303
    db.session.refresh(run)
    saved = dict(kg_edit(worker, run), workers="3", output_index="0", output_quantity="0")
    assert worker.post(edit, data=dict(saved, output_index="9")).status_code == 422
    assert worker.post(edit, data=saved).status_code == 303
    db.session.refresh(run)
    assert (run.workers, run.output_name, run.output_unit, run.output_quantity) == (3, "桑葚汁", "瓶", 0)
    assert run.actual_quantity is run.loss_rate is None


def test_only_admin_retires_qr_preserving_history_and_pending_finish(worker, material, application):
    admin = account(application, "admin", "admin")
    peer = account(application, "peer")
    url = scan(material)
    stale = kg_start(peer, url)
    run = begin(worker, material)
    fields = original(material)
    delete = f"{QRS}/{material.id}/delete"
    assert worker.post(delete, data=fields).status_code == 403
    assert admin.post(delete, data=dict(fields, original_options="stale")).status_code == 409
    assert admin.post(delete, data=fields).status_code == 303
    assert admin.post(delete, data=fields).status_code == 404
    db.session.refresh(material)
    assert material.deleted_at is not None and scan(material) == url
    log = db.session.scalars(select(AuditLog).filter_by(action="production_job_deleted")).one()
    assert log.target == str(material.id) and json.loads(log.detail)["name"] == material.name
    assert material.name not in peer.get(QRS).text and material.name not in peer.get("/production/").text
    assert admin.get(f"{QRS}/{material.id}/print").status_code == 404
    assert admin.get(f"{QRS}/print/selection?label={material.id}").status_code == 404
    assert peer.post(url, data=stale).location == "/production/"
    assert worker.post(url, data=kg_finish(worker, url, run)).status_code == 303
    assert worker.get(url).location == "/production/"
    db.session.refresh(run)
    assert run.deleted_at is None and run.ended_at == START and run.output_name == "桑葚肉"
    assert db.session.scalars(select(ProductionRun)).one().id == run.id
    assert "桑葚肉" in admin.get("/production/history", query_string=DAY).text


def test_retired_legacy_qr_accepts_only_its_old_finish_then_rescan(worker, application, monkeypatch):
    admin = account(application, "admin", "admin")
    old = create(worker, "semi", "桑椹汁")
    other = create(worker, "finished", "飲品")
    run = begin(worker, old)
    assert admin.post(f"{QRS}/{old.id}/delete", data=original(old)).status_code == 303
    monkeypatch.setattr(production, "utcnow", lambda: LATER)
    url = scan(other)
    page = worker.get(url).text
    assert 'name="loss_rate"' in page and 'name="output_index"' not in page
    fields = finish_form(worker, url, run.id, loss_rate="1.25", actual_end_time="14:30")
    assert worker.post(scan(old), data=dict(fields, output_index="0")).status_code == 422
    assert worker.post(scan(old), data=fields).location == "/production/"
    db.session.refresh(run)
    assert (run.ended_at, run.loss_rate, run.deleted_at) == (datetime(2026, 12, 14, 6, 30), Decimal("1.25"), None)
    assert worker.get(scan(old)).location == "/production/"
    assert worker.post(url, data=start_form(worker, url, input_kg="10")).status_code == 422
    fresh = begin(worker, other)
    assert worker.post(url, data=finish_form(worker, url, fresh.id, output_quantity="1")).status_code == 422
    assert worker.post(url, data=finish_form(worker, url, fresh.id, workers_1="1")).status_code == 422
    assert worker.post(url, data=finish_form(worker, url, fresh.id)).status_code == 303
    db.session.refresh(fresh)
    assert fresh.kind == "finished" and not fresh.is_material and fresh.actual_quantity == Decimal("10.75")


def test_material_correction_checks_destination_and_prevents_unit_mixups(worker, material):
    other = create(worker, "finished", "飲品")
    assert worker.post(QRS, data=dict(kind="semi", name="水蜜桃", output_name="水蜜桃蜜", output_unit="盒")).status_code == 303
    target = db.session.scalars(select(ProductionJob).filter_by(name="水蜜桃")).one()
    run = begin(worker, material)
    assert worker.post(scan(material), data=kg_finish(worker, scan(material), run)).status_code == 303
    db.session.refresh(run)
    edit = path(run, "edit")
    fields = dict(kg_edit(worker, run), workers="2", output_index="0", output_quantity="8")
    assert worker.post(edit, data=dict(fields, job_id=other.id, expected_kind="finished")).status_code == 422
    assert worker.post(edit, data=dict(fields, job_id=target.id)).status_code == 422
    new = dict(fields, job_id=target.id, expected_options=options_revision(target.id, target.output_options))
    assert worker.post(edit, data=dict(new, output_index="1")).status_code == 422
    assert worker.post(edit, data=new).status_code == 303
    db.session.refresh(run)
    assert (run.job_id, run.output_name, run.output_unit, run.output_quantity) == (target.id, "水蜜桃蜜", "盒", 8)
