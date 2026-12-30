"""Compact, aggregate-only email for the two patrol departments."""
from datetime import date, datetime
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import format_datetime, make_msgid
from zoneinfo import ZoneInfo


_NOTE = "總務不含工務。異常僅計本期回報、寄信時仍未結案的案件。"


def _number_cell(count, unit):
    if type(count) is not int or count < 0:
        raise ValueError("Expected a non-negative patrol count")
    color = "#9c3d16" if count else "#146452"
    return (f'<td align="center" style="padding:12px 2px;border-bottom:1px solid #dbe5e4;'
            f'color:{color};font-size:18px"><strong>{count}</strong> {unit}</td>')


def build_weekly_message(stats, sender, recipients) -> EmailMessage:
    """Build both MIME alternatives from the same totals and validated addresses."""
    start, end = stats["start"], stats["end"]
    if type(start) is not date or type(end) is not date or start > end:
        raise ValueError("Expected a patrol date range")
    period = f"{start:%Y/%m/%d} – {end:%Y/%m/%d}"
    subject = f"廠區巡檢週報｜{period}"
    lines = [subject, ""]
    rows = []
    for key, label in (("general", "總務"), ("safety", "職安")):
        missed, issues = stats[key]["missed"], stats[key]["open_issues"]
        rows.append(
            '<tr><th scope="row" align="left" style="padding:12px 8px;'
            f'border-bottom:1px solid #dbe5e4;font-size:16px">{label}</th>'
            f'{_number_cell(missed, "次")}{_number_cell(issues, "件")}</tr>'
        )
        lines.append(f"{label}　漏打 {missed} 次，未結案異常 {issues} 件")

    # Inline styles and a fluid table keep the report usable without media queries.
    html = f"""<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="margin:0;padding:12px;color:#193539;background-color:#ffffff">
<div style="max-width:520px;font-family:Arial,'Microsoft JhengHei',sans-serif;line-height:1.5">
<h1 style="font-size:21px;color:#104c4a;margin:0">廠區巡檢週報</h1>
<p style="margin:2px 0 14px;font-size:15px;color:#425c61">{period}</p>
<table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:14px">
<thead><tr bgcolor="#e5f2ef">
<th scope="col" width="24%" align="left" style="padding:9px 8px">單位</th>
<th scope="col" width="38%" align="center" style="padding:9px 2px">漏打總次數</th>
<th scope="col" width="38%" align="center" style="padding:9px 2px">未結案異常</th>
</tr></thead><tbody>{''.join(rows)}</tbody></table>
<p style="margin:12px 0 0;color:#425c61;font-size:14px">{_NOTE}</p>
</div></body></html>"""
    message = EmailMessage(policy=SMTP)
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message["Date"] = format_datetime(datetime.now(ZoneInfo("Asia/Taipei")))
    message["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1])
    message["Subject"] = subject
    message.set_content("\n".join([*lines, "", _NOTE]))
    message.add_alternative(html, subtype="html")
    return message
