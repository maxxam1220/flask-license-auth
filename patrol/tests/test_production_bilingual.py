"""The shop floor sees both languages regardless of the patrol language preference."""
from datetime import datetime, timedelta
import re

import pytest

from models import db
from production_models import ProductionJob, ProductionRun
from test_app import actors_only, application, login
from test_production_flow import finish_form, start_form


def visible(html):
    return re.sub(r"<[^>]*>", "", html)


def test_material_history_uses_kg_and_translates_only_the_selected_output(application, actors_only):
    worker = actors_only["inspector"]
    options = [{"name": "桑葚汁", "unit": "瓶"}, {"name": "桑葚肉", "unit": "包"}]
    job = ProductionJob(name="桑葚", kind="semi", created_by_id=worker.id, output_options=options)
    start = datetime(2026, 12, 10, 1)
    done = ProductionRun(job=job, user=worker, kind="semi", output_options=options, started_at=start,
                         ended_at=start + timedelta(hours=1), planned_quantity=10, defect_quantity=1,
                         output_index=0, output_quantity=12, workers=3)
    active = ProductionRun(job=job, user=worker, kind="semi", output_options=options, started_at=start + timedelta(hours=2),
                           planned_quantity=6, defect_quantity=0)
    db.session.add_all([job, done, active])
    db.session.commit()
    client = application.test_client()
    login(client)
    filters = {"date_from": "2026-12-10", "date_to": "2026-12-10"}
    history = visible(client.get("/production/history", query_string=filters).text)
    for text in ("桑葚(Dâu tằm)", "投入數量(Khối lượng đầu vào)", "原料良率(Tỷ lệ nguyên liệu đạt)",
                 "產出品名(Tên sản phẩm đầu ra)", "產出數量(Số lượng đầu ra)", "桑葚汁(Nước dâu tằm)",
                 "12 瓶(chai)", "9 KG", "90.00%", "進行中(Đang thực hiện)", "100.00%"):
        assert text in history
    assert not any(text in history for text in ("桑葚肉", "損耗率", "生產數量", "None", "刪除"))
    active_html = client.get("/production/history", query_string={**filters, "run_id": active.id}).text
    assert "桑葚汁" not in active_html and "6 KG" in active_html
    assert "—" in active_html and f"/history/{active.id}/edit" in active_html

    standard = ProductionRun(job=job, user=worker, kind="finished", started_at=start, ended_at=start,
                             planned_quantity=7, actual_quantity=6, defect_quantity=1, workers=2)
    legacy = ProductionRun(job=job, user=worker, kind="semi", started_at=start, ended_at=start,
                           planned_quantity=8, actual_quantity=5, defect_quantity=1, workers=2, loss_rate=4)
    db.session.add_all([standard, legacy])
    db.session.commit()
    mixed = visible(client.get("/production/history", query_string=filters).text)
    assert "生產數量(Số lượng sản xuất)" in mixed and "12 瓶(chai)" in mixed
    assert "舊版(Phiên bản cũ)" in mixed and "4.00%" in mixed and "8 KG" not in mixed


def test_two_outputs_pair_quantities_with_headcounts_without_repeating_batch(application, actors_only):
    worker = actors_only["inspector"]
    options = [{"name": "桑葚汁", "unit": "瓶"}, {"name": "桑葚肉", "unit": "包"}]
    job = ProductionJob(name="桑葚", kind="semi", created_by_id=worker.id, output_options=options)
    start = datetime(2026, 12, 10, 1)
    run = ProductionRun(job=job, user=worker, kind="semi", output_options=options, started_at=start,
                        ended_at=start + timedelta(hours=2), planned_quantity=500, defect_quantity=50,
                        output_index=0, output_quantity=300, workers=4,
                        additional_outputs=[{"index": 1, "quantity": 80, "workers": 2}])
    db.session.add(run)
    db.session.commit()
    job.output_options = [{"name": "其他產出", "unit": "盒"}]
    db.session.commit()
    filters = {"date_from": "2026-12-10", "date_to": "2026-12-10", "kind": "semi"}
    client = application.test_client()
    login(client)
    history = client.get("/production/history", query_string=filters).text
    assert "共 1 筆" in history and history.count(f"/history/{run.id}/edit") == 1
    assert "Nước dâu tằm" in history and "Thịt quả dâu tằm" in history
    assert "300 瓶(chai)" in history and "80 包(gói)" in history
    assert f"/history/{run.id}/delete" not in history
    admin = application.test_client()
    login(admin, "manager")
    analytics = admin.get("/production/analytics", query_string=filters).text
    assert "共 1 筆 · 已完工 1 筆 · 進行中 0 筆" in analytics
    assert analytics.count("2:00:00") == 1 and analytics.count("查看明細") == 1
    confirmation = admin.get(f"/production/history/{run.id}/delete").text
    for html in (history, analytics, confirmation):
        page = visible(html)
        assert page.count("450 KG") == page.count("90.00%") == 1
        assert "其他產出" not in page and "6 人" not in page
        juice, pulp = page.split("桑葚汁", 1)[1].split("桑葚肉", 1)
        assert "300 瓶" in juice and "4 人" in juice
        assert "80 包" in pulp and "2 人" in pulp
    assert "確認刪除這筆報工" in confirmation


@pytest.mark.parametrize("language", ["zh-Hant", "vi", "id"])
def test_worker_sees_both_languages_without_renaming_items(application, actors_only, language):
    user = actors_only["inspector"]
    user.role, user.patrol_category, user.ui_language = "production_worker", None, language
    db.session.commit()
    client = application.test_client()
    login(client)
    home = visible(client.get("/production/").text)
    for pair in ("報工首頁(Trang chủ báo công)", "品項 QR Code(Mã QR mặt hàng)",
                 "查詢報工(Tra cứu báo công)", "掃描 QR Code(Quét mã QR)", "選擇品項(Chọn mặt hàng)"):
        assert pair in home
    assert "分析報表" not in home
    name = "三明治 <A> 至 B & C"
    listing = client.post("/production/qrs", data={"name": name}, follow_redirects=True).text
    assert "品項已建立，可列印 QR Code。(Đã tạo mặt hàng." in listing
    assert "新增品項(Thêm mặt hàng)" in visible(listing) and "單印(In riêng)" in visible(listing)
    assert "三明治 &lt;A&gt; 至 B &amp; C" in listing and name not in listing
    item = db.session.scalar(db.select(ProductionJob))
    assert item.name == name
    printed = client.get(f"/production/qrs/{item.id}/print").text
    assert "列印 1 張標籤(In 1 nhãn)" in visible(printed)
    label = re.search(r"<article\b[^>]*>(.*?)</article>", printed, re.DOTALL)
    assert visible(label[1]).strip() == "三明治 &lt;A&gt; 至 B &amp; C"
    job = f"/production/j/{item.token}"
    assert "上工(Bắt đầu)" in visible(client.get(job).text)
    error = client.post(job, data=start_form(client, job, workers="0"))
    assert error.status_code == 422 and "Số người tham gia phải là số nguyên" in error.text
    started = client.post(job, data=start_form(client, job), follow_redirects=True)
    assert "三明治 &lt;A&gt; 至 B &amp; C 已上工。(Đã bắt đầu.)" in started.text and name not in started.text
    assert "下工(Kết thúc)" in visible(client.get(job).text)
    run = db.session.scalar(db.select(ProductionRun))
    bad = client.post(job, data=finish_form(client, job, run.id, defect_quantity="75"))
    assert bad.status_code == 422 and "Số lượng lỗi không được vượt quá" in bad.text
    assert "已下工。(Đã kết thúc.)" in client.post(job, data=finish_form(client, job, run.id), follow_redirects=True).text
    history = client.get("/production/history").text
    assert "報工紀錄(Lịch sử báo công)" in visible(history)
    assert "實際投入量(Số lượng đầu vào thực tế)" in visible(history)
    assert "編輯(Chỉnh sửa)" in visible(history) and "刪除(Xóa)" not in visible(history)
    assert "儲存變更(Lưu thay đổi)" in visible(client.get(f"/production/history/{run.id}/edit").text)


def test_history_pagination_and_errors_do_not_translate_analytics(application, actors_only):
    user = actors_only["manager"]
    job = ProductionJob(name="藍莓", created_by_id=user.id)
    db.session.add(job)
    start = datetime(2026, 12, 10, 4)
    for _ in range(51):
        db.session.add(ProductionRun(job=job, user=user, started_at=start, ended_at=start,
                                    planned_quantity=5, actual_quantity=5, defect_quantity=0, workers=2))
    db.session.commit()
    client = application.test_client()
    login(client, "manager")
    filters = {"date_from": "2026-12-10", "date_to": "2026-12-10"}
    html = visible(client.get("/production/history", query_string=filters).text)
    assert "下一頁(Trang sau)" in html and "刪除(Xóa)" in html
    assert "第 1 / 2 頁(Trang 1 / 2)" in html
    invalid = client.get("/production/history?date_from=bad")
    assert invalid.status_code == 400 and "Hãy nhập khoảng ngày hợp lệ." in invalid.text
    analysis = client.get("/production/analytics", query_string=filters).text.split("<main")[1].split("</main>")[0]
    assert "管理分析報表" in analysis and "下一頁" in analysis and "Trang sau" not in analysis
    assert "製成品(Thành phẩm)" in visible(analysis) and "半成品(Bán thành phẩm)" in visible(analysis)
    assert "損耗率" not in analysis
