"""Reusable production labels, ordinary employee access and scanner entry points."""

import base64
import io
import re
from urllib.parse import parse_qs, urlsplit

from PIL import Image, ImageChops
import pytest
import qrcode
from sqlalchemy import select

from models import db
from production_models import ProductionJob, ProductionRun
from test_app import actors_only, application, login
from test_production_flow import start_form


@pytest.mark.parametrize("path", ["/production/qrs", "/production/qrs/print", "/production/qrs/3/print"])
def test_labels_require_production_sign_in(application, path):
    response = application.test_client().get(path)
    assert response.status_code == 302
    location = urlsplit(response.location)
    assert location.path == "/production/login"
    assert parse_qs(location.query)["next"] == [path]


def test_employee_can_create_and_reprint_reusable_labels(application, actors_only):
    client = application.test_client()
    login(client)
    first = client.post("/production/qrs", data={"name": "  裝箱 A  "})
    assert first.status_code == 303
    assert urlsplit(first.location).path == "/production/qrs"
    job = db.session.scalars(select(ProductionJob)).one()
    assert job.name == "裝箱 A" and job.created_by_id == actors_only["inspector"].id
    token = job.token
    client.post("/production/qrs", data={"name": job.name})
    assert db.session.scalars(select(ProductionJob)).one().token == token

    other = application.test_client()
    login(other, "colleague")
    listing = other.get("/production/qrs")
    assert listing.status_code == 200
    assert f'/production/j/{token}' in listing.text
    assert f'/production/qrs/{job.id}/print' in listing.text
    assert '品項清單與列印' in listing.text
    assert 'href="/production/qrs/print"' not in listing.text and 'value="entry"' not in listing.text
    assert '製造報工入口' not in listing.text
    for path, target in [(f"/production/qrs/{job.id}/print", f"/production/j/{token}"),
                         ("/production/qrs/print", "/production/")]:
        address = application.config["PUBLIC_BASE_URL"] + target
        page = other.get(path)
        assert page.status_code == 200
        assert 'rel="icon" type="image/x-icon" href="/static/logo.ico"' in page.text
        assert f'href="{address}"' in page.text
        image_src = re.search(r'src="data:image/png;base64,([^"]+)"', page.text)[1]
        actual = Image.open(io.BytesIO(base64.b64decode(image_src))).convert("L")
        expected = qrcode.make(address, error_correction=qrcode.constants.ERROR_CORRECT_M).convert("L")
        assert actual.size == expected.size
        assert ImageChops.difference(actual, expected).getbbox() is None
        assert image_src in client.get(path).text
    assert db.session.scalar(select(db.func.count(ProductionRun.id))) == 0


def test_invalid_and_missing_labels(application, actors_only):
    client = application.test_client()
    login(client)
    for invalid in (" ", "三" * 161, "品項\nA"):
        assert client.post("/production/qrs", data={"name": invalid}).status_code == 303
    assert db.session.scalars(select(ProductionJob)).all() == []
    empty = client.get("/production/qrs")
    assert "尚無品項" in empty.text and 'name="label"' not in empty.text
    assert '列印勾選的標籤' not in empty.text
    assert client.get("/production/qrs/12345/print").status_code == 404


def test_combine_selected_labels_in_five_centimeter_a4_grid(application, actors_only):
    client = application.test_client()
    login(client)
    names = [f"測試品項 {i:02}" for i in range(21)] + ["製" * 160]
    jobs = [ProductionJob(name=name, created_by_id=actors_only["inspector"].id) for name in names]
    db.session.add_all(jobs)
    db.session.commit()
    selected = [("label", str(job.id)) for job in jobs[1:]]
    page = client.get("/production/qrs/print/selection", query_string=selected + [selected[-1]])
    assert page.status_code == 200
    assert "列印 21 張標籤" in page.text and "製造報工入口" not in page.text
    assert page.text.count('class="production-print-sheet"') == 2
    assert page.text.count('src="data:image/png;base64,') == 21
    assert "label-dense" in page.text and names[-1] in page.text
    assert names[0] not in page.text and all(name in page.text for name in names[1:])
    assert client.get("/production/qrs/print/selection").status_code == 302
    assert client.get("/production/qrs/print/selection?label=987654").status_code == 404
    assert client.get("/production/qrs/print/selection?label=0").status_code == 400
    css = client.get("/static/production-scan.css").text
    assert "width: 50mm; height: 50mm" in css
    assert "size: A4 portrait" in css and "repeat(4, 50mm)" in css


def test_scanner_assets_camera_access_and_fallback(application, actors_only):
    client = application.test_client()
    login(client)
    for path in ("/production/", "/production/qrs"):
        page = client.get(path)
        assert page.status_code == 200
        assert 'rel="icon" type="image/x-icon" href="/static/logo.ico"' in page.text
        assert 'data-production-scan' in page.text
        assert 'data-decoder="/static/vendor/jsqr-1.4.0.js"' in page.text
        assert 'data-job="/production/j/QR_TOKEN"' in page.text
        assert 'data-entry="/production/"' in page.text
        assert '手機內建相機' in page.text
        assert 'camera=(self)' in page.headers["Permissions-Policy"]
    assert client.get("/static/production-scan.js").status_code == 200
    assert client.get("/static/vendor/jsqr-1.4.0.js").status_code == 200


def test_scanner_knows_the_server_restored_an_unsaved_form(application, actors_only):
    client = application.test_client()
    login(client)
    job = ProductionJob(name="切片", created_by_id=actors_only["inspector"].id)
    db.session.add(job)
    db.session.commit()
    path = "/production/j/" + job.token
    assert 'data-draft="1"' not in client.get(path).text
    rejected = client.post(path, data=start_form(client, path, workers="0", planned_quantity="23"))
    assert rejected.status_code == 422
    assert 'data-draft="1"' in rejected.text and 'value="23"' in rejected.text
