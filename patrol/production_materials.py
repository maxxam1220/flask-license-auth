"""Product choices for KG-based runs. The choice list is frozen when work starts."""
import hashlib
import json
import re

from flask import request


LABELS = {
    "豬柳條": "Thịt heo thái sợi", "雞肉片": "Thịt gà thái lát",
    "桑葚": "Dâu tằm", "水蜜桃": "Đào",
    "黑胡椒豬柳調理包": "Gói thịt heo sốt tiêu đen", "咖哩雞調理包": "Gói cà ri gà",
    "桑葚汁": "Nước dâu tằm", "桑葚肉": "Thịt quả dâu tằm", "水蜜桃蜜": "Mật đào",
    "包": "gói", "盒": "hộp", "瓶": "chai",
}
OUTPUT_FIELDS = {"output_index", "output_quantity"}
INPUT_FIELDS = {"input_kg", "defect_kg"}
LEGACY_FIELDS = {"planned_quantity", "actual_quantity", "defect_quantity", "loss_rate"}
BAD_FORM = "欄位不符，請重新開啟報工表單。(Vui lòng mở lại biểu mẫu báo công.)"


def material_label(text):
    return f"{text}({LABELS[text]})" if text in LABELS else text


def options_revision(job_id, options):
    data = json.dumps([job_id, options], sort_keys=True)
    return hashlib.sha256(data.encode()).hexdigest()


def read_options(kind):
    names = request.form.getlist("output_name")
    units = request.form.getlist("output_unit")
    if kind != "semi":
        if any(names) or any(units):
            raise ValueError("只有半成品可設定產出。(Chỉ bán thành phẩm mới có thể đặt đầu ra.)")
        return None
    if not 1 <= len(names) <= 12 or len(names) != len(units):
        raise ValueError("請設定 1 至 12 種產出及單位。(Hãy nhập từ 1 đến 12 sản phẩm đầu ra và đơn vị.)")
    options = []
    for name, unit in zip(names, units):
        name, unit = name.strip(), unit.strip()
        if not (1 <= len(name) <= 160 and 1 <= len(unit) <= 12 and name.isprintable() and unit.isprintable()):
            raise ValueError("請填妥產出品名與單位。(Hãy điền đủ tên sản phẩm đầu ra và đơn vị.)")
        option = dict(name=name, unit=unit)
        if option in options:
            raise ValueError("產出品名與單位不可重複。(Tên sản phẩm và đơn vị không được trùng nhau.)")
        options.append(option)
    return options


def reject_fields(fields):
    if (fields.intersection(request.form) or "additional_outputs" in request.form
            or ("output_index" in fields and _indexed_fields())):
        raise ValueError(BAD_FORM)


def _indexed_fields():
    return {name for name in request.form if name.startswith(("output_quantity_", "workers_", "output_index_"))}


def material_input():
    from production import read_quantity

    reject_fields(LEGACY_FIELDS)
    gross = read_quantity("input_kg", "投入數量 (KG)", positive=True)
    defect = read_quantity("defect_kg", "不良數量 (KG)")
    if defect > gross:
        raise ValueError("不良數量不可超過投入數量。(Khối lượng lỗi không được vượt quá khối lượng đầu vào.)")
    return dict(planned_quantity=gross, defect_quantity=defect)


def material_output(options):
    from production import read_workers

    reject_fields(LEGACY_FIELDS)
    indices = request.form.getlist("output_index")
    if not indices:
        raise ValueError("請至少勾選一種產出。(Hãy chọn ít nhất một sản phẩm đầu ra.)")
    if len(indices) != len(set(indices)) or not set(indices) <= {str(i) for i in range(len(options))}:
        raise ValueError(BAD_FORM)
    # A single product (or a form opened before the upgrade) posts the original
    # scalar fields. Checkbox values are keyed by the frozen choice, never order.
    indexed = _indexed_fields()
    if indexed:
        expected = {f"{field}_{i}" for i in indices for field in ("output_quantity", "workers")}
        if indexed != expected or "workers" in request.form or "output_quantity" in request.form:
            raise ValueError("請為每個勾選的產出填寫數量和人數。(Nhập số lượng và số người cho từng sản phẩm đã chọn.)")
    elif len(indices) != 1:
        raise ValueError(BAD_FORM)
    lines = []
    for index in sorted(map(int, indices)):
        suffix = f"_{index}" if indexed else ""
        amounts = request.form.getlist("output_quantity" + suffix)
        if len(amounts) != 1 or not re.fullmatch(r"[0-9]{1,12}", amounts[0]):
            raise ValueError("產出數量請填 0 至 999999999999 的整數。(Nhập số nguyên từ 0 đến 999999999999.)")
        lines.append(dict(index=index, quantity=int(amounts[0]), workers=read_workers("workers" + suffix)))
    first = lines[0]
    return dict(output_index=first["index"], output_quantity=first["quantity"], workers=first["workers"],
                additional_outputs=lines[1:] or None)
