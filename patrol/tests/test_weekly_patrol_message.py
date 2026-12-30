"""The manager email is tested entirely in memory, without a mail server."""
from datetime import date, timedelta
from email.parser import BytesParser
from email.policy import default
import re

import pytest

from weekly_patrol_message import build_weekly_message


SENDER = "sender@example.invalid"
RECIPIENTS = tuple(f"manager{i}@example.invalid" for i in range(5))


@pytest.fixture
def stats():
    return {
        "start": date(2026, 12, 28), "end": date(2027, 1, 1),
        "general": {"missed": 0, "open_issues": 3, "note": "not in the email"},
        "safety": {"missed": 12, "open_issues": 0},
        "engineering": {"missed": 8888, "open_issues": 9999},
    }


def test_wire_format_and_manager_summary(stats):
    raw = build_weekly_message(stats, SENDER, RECIPIENTS).as_bytes()
    message = BytesParser(policy=default).parsebytes(raw)
    assert not message.defects
    assert message["Subject"] == "廠區巡檢週報｜2026/12/28 – 2027/01/01"
    assert message["From"] == SENDER
    assert tuple(address.addr_spec for address in message["To"].addresses) == RECIPIENTS
    assert not {"Bcc", "Cc", "Reply-To"}.intersection(message.keys())
    assert message["Date"].datetime.utcoffset() == timedelta(hours=8)
    assert message["Message-ID"].endswith("@example.invalid>")
    assert message.get_content_type() == "multipart/alternative"
    assert [part.get_content_type() for part in message.iter_parts()] == ["text/plain", "text/html"]
    assert not list(message.iter_attachments())
    plain, html = [part.get_content() for part in message.iter_parts()]
    for body in (plain, html):
        assert "2026/12/28 – 2027/01/01" in body
        assert "總務不含工務" not in body and "異常僅計" not in body and "寄信時仍未結案" not in body
        assert "not in the email" not in body and "8888" not in body and "9999" not in body
        assert SENDER not in body and not any(address in body for address in RECIPIENTS)
    assert "總務　漏打 0 次，未結案異常 3 件" in plain
    assert "職安　漏打 12 次，未結案異常 0 件" in plain
    assert plain.rstrip().endswith("未結案異常 0 件")
    assert html.split("</table>", 1)[1].strip() == "</div></body></html>"
    assert not re.search(r"<(a|img|script|link)\b", html, flags=re.I)
    assert "漏打總次數" in html and "未結案異常" in html
    rows = re.findall(r"<tr>(.+?)</tr>", html)
    assert [re.sub(r"<[^>]*>", "", row) for row in rows] == ["總務0 次3 件", "職安12 次0 件"]


def test_all_zeroes_still_have_two_complete_rows(stats):
    for team in ("general", "safety"):
        stats[team] = {"missed": 0, "open_issues": 0}
    plain, html = [part.get_content() for part in build_weekly_message(stats, SENDER, RECIPIENTS).iter_parts()]
    assert plain.count("漏打 0 次，未結案異常 0 件") == 2
    assert html.count("<strong>0</strong>") == 4


@pytest.mark.parametrize("bad_count", [None, -1, False, "<img src=x>"])
def test_bad_data_cannot_be_shown_as_totals(stats, bad_count):
    stats["safety"]["open_issues"] = bad_count
    with pytest.raises(ValueError):
        build_weekly_message(stats, SENDER, RECIPIENTS)


def test_bad_period_is_not_mailed(stats):
    stats["end"] = date(2026, 12, 27)
    with pytest.raises(ValueError):
        build_weekly_message(stats, SENDER, RECIPIENTS)
