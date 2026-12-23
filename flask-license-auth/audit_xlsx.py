"""Build the login history download in the Flask worker, without a disk copy."""
from datetime import datetime
from io import BytesIO

from xlsxwriter import Workbook


COLUMNS = (
    ("event_time", "登入時間（台北）", 24),
    ("username", "使用者帳號", 17),
    ("event_label", "登入事件", 21),
    ("machine_name", "裝置名稱", 22),
    ("local_ip", "內網 IP", 19),
    ("public_ip", "外網 IP", 19),
    ("app_version", "程式版本", 14),
    ("client_os", "作業系統", 20),
    ("note", "備註", 44),
    ("action", "事件代碼", 26),
)


class CellTooLong(ValueError):
    """An audit field cannot be represented losslessly in an Excel cell."""


def login_history_xlsx(rows, action_labels):
    output = BytesIO()
    with Workbook(output, {"in_memory": True}) as book:
        sheet = book.add_worksheet("登入紀錄")
        sheet.freeze_panes(1, 2)
        sheet.autofilter(0, 0, len(rows), len(COLUMNS) - 1)
        sheet.hide_gridlines(2)
        sheet.set_row(0, 26)
        sheet.set_default_row(20)
        base = {"font_name": "Microsoft JhengHei", "font_size": 10, "valign": "vcenter"}
        header = book.add_format({**base, "bg_color": "#24374D", "font_color": "#FFFFFF",
                                  "bold": True, "align": "left", "indent": 1})
        for col, (_, label, width) in enumerate(COLUMNS):
            sheet.set_column(col, col, width)
            sheet.write_string(0, col, label, header)

        styles = []
        for background in ("#F0F5FA", "#FFFFFF"):
            body = {**base, "bg_color": background, "font_color": "#233448",
                    "align": "left", "text_wrap": True, "num_format": "@"}
            styles.append({
                "text": book.add_format(body),
                "time": book.add_format({**body, "num_format": "yyyy-mm-dd hh:mm:ss"}),
                "ok": book.add_format({**body, "font_color": "#12674F"}),
                "fail": book.add_format({**body, "font_color": "#A92C37", "bold": True}),
            })

        for number, row in enumerate(rows, start=1):
            formats = styles[number % 2]
            action = row.get("action")
            for col, (key, _, _) in enumerate(COLUMNS):
                value = row.get(key)
                style = formats["text"]
                if key == "event_time" and value:
                    # The shared query already returns local Taipei time to the second.
                    try:
                        timestamp = datetime.fromisoformat(value)
                    except ValueError:
                        timestamp = None
                    if timestamp and timestamp.year >= 1900:
                        sheet.write_datetime(number, col, timestamp, formats["time"])
                        continue
                if key == "event_label":
                    value = action_labels.get(action, "其他事件")
                    if action == "login_success":
                        style = formats["ok"]
                    elif action in ("login_fail", "password_change_fail"):
                        style = formats["fail"]
                if value is None or value == "":
                    sheet.write_blank(number, col, None, style)
                    continue
                # Explicit strings preserve leading zeroes and never become formulas or URLs.
                if sheet.write_string(number, col, str(value), style) == -2:
                    raise CellTooLong
    return output.getvalue()
