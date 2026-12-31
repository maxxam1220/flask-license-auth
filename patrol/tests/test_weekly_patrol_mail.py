"""Scheduler, SMTP outcomes and durable claims. Never contact Gmail."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from io import BytesIO
from smtplib import SMTPAuthenticationError, SMTPDataError, SMTPRecipientsRefused
from unittest.mock import Mock
from zipfile import ZipFile

from flask import Flask
import pytest
from sqlalchemy import func, select

import weekly_patrol_mail as mail
from models import AuditLog, TAIPEI, db
from test_app import application
from test_postgres_features import postgres_app


MONDAY = datetime(2027, 1, 4, 9, tzinfo=TAIPEI)
TEST_SENDER = "report@example.invalid"
TEST_TO = tuple(f"manager{i}@example.invalid" for i in range(5))


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("PATROL_WEEKLY_MAIL", "1")
    monkeypatch.setenv("PATROL_WEEKLY_SERVICE_ID", "srv-test")
    monkeypatch.setenv("RENDER_SERVICE_ID", "srv-test")
    monkeypatch.setenv("IS_PULL_REQUEST", "false")
    monkeypatch.delenv("PATROL_WEEKLY_PREVIEW_FOR", raising=False)
    monkeypatch.setenv("PATROL_WEEKLY_SENDER", TEST_SENDER)
    monkeypatch.setenv("PATROL_WEEKLY_RECIPIENTS", ", ".join(TEST_TO))
    monkeypatch.setenv("PATROL_GMAIL_APP_PASSWORD", "abcd efgh ijkl mnop")
    return mail.MailSettings.from_environment()


@pytest.fixture(autouse=True)
def smtp(monkeypatch):
    factory = Mock()
    factory.return_value.send_message.return_value = {}
    monkeypatch.setattr(mail.smtplib, "SMTP_SSL", factory)
    return factory.return_value


def _states():
    with db.session.begin():
        return db.session.scalars(select(AuditLog.detail).filter_by(action=mail.ACTION)
                                  .order_by(AuditLog.id)).all()


@pytest.mark.parametrize("delta,due", [
    (-86400, False), (-1, False), (0, True), (60, True),
    (15 * 3600 - 1, True), (15 * 3600, False), (7 * 86400, True),
])
def test_schedule_in_taipei(delta, due):
    now = (MONDAY + timedelta(seconds=delta)).astimezone(timezone.utc)
    active, following = mail._schedule(now)
    assert active is due and following.weekday() == 0 and following.hour == 9
    assert now < following <= now + timedelta(weeks=1)


@pytest.mark.parametrize("bad", [
    "", ",".join(TEST_TO[:4]), ",".join(TEST_TO[:4] + (TEST_TO[0].upper(),)),
    ",".join(TEST_TO[:4] + ("person@outside.invalid",)),
    ",".join(TEST_TO[:4] + (TEST_SENDER,)),
    ",".join(TEST_TO) + "\r\nBcc: other@example.invalid",
])
def test_configuration_rejects_unknown_destinations(settings, monkeypatch, bad):
    monkeypatch.setenv("PATROL_WEEKLY_RECIPIENTS", bad)
    with pytest.raises(ValueError):
        mail.MailSettings.from_environment()


@pytest.mark.parametrize("production,testing,enabled,starts", [
    (False, False, "1", False), (True, True, "1", False), (True, False, "0", False),
    (True, False, "1", True),
])
def test_only_production_web_process_starts_once(settings, monkeypatch, production, testing, enabled, starts):
    app = Flask(__name__)
    app.testing = testing
    app.config["APP_ENV"] = "production" if production else "development"
    monkeypatch.setenv("PATROL_WEEKLY_MAIL", enabled)
    worker = Mock()
    worker.return_value.ident = None
    worker.return_value.start.side_effect = lambda: setattr(worker.return_value, "ident", 123)
    monkeypatch.setattr(mail, "Thread", worker)
    mail.configure_weekly_mail(app)
    worker.return_value.start.assert_not_called()
    app.test_client().get("/healthz")
    app.test_client().get("/healthz")
    assert worker.return_value.start.call_count == int(starts)


def test_bad_secret_disables_only_mail(settings, monkeypatch, caplog):
    app = Flask(__name__)
    app.config["APP_ENV"] = "production"
    monkeypatch.setenv("PATROL_GMAIL_APP_PASSWORD", "do-not-print")
    worker = Mock()
    monkeypatch.setattr(mail, "Thread", worker)
    mail.configure_weekly_mail(app)
    worker.assert_not_called()
    assert "inactive" in caplog.text and "do-not-print" not in caplog.text
    assert settings.password not in repr(settings)


def test_readonly_preview_and_off_schedule_do_not_send(application, smtp, settings, monkeypatch):
    monkeypatch.setattr(mail, "_now", lambda: MONDAY)
    result = application.test_cli_runner().invoke(args=["weekly-patrol-preview"])
    assert result.exit_code == 0 and "2026/12/28" in result.output and "未結案異常" in result.output
    db.session.remove()  # The SQLite fixture shares the CLI's application context.
    for moment in (MONDAY - timedelta(seconds=1), MONDAY + timedelta(days=1)):
        assert not mail._deliver(moment, settings)
    smtp.login.assert_not_called()
    smtp.send_message.assert_not_called()
    assert not _states()


def test_startup_auth_only_then_wake_on_the_minute(application, smtp, settings, monkeypatch):
    monkeypatch.setattr(mail, "_now", lambda: MONDAY - timedelta(seconds=27))
    pause = Mock(side_effect=StopIteration)
    monkeypatch.setattr(mail, "sleep", pause)
    with pytest.raises(StopIteration):
        mail._run(application, settings)
    smtp.login.assert_called_once_with(TEST_SENDER, "abcdefghijklmnop")
    smtp.send_message.assert_not_called()
    pause.assert_called_once_with(27)
    assert not _states()


def _check_regular_recipients(call):
    # The SMTP envelope determines delivery even if the visible headers are correct.
    assert call.kwargs == {"from_addr": TEST_SENDER, "to_addrs": TEST_TO + (TEST_SENDER,)}
    msg = BytesParser(policy=policy.default).parsebytes(call.args[0].as_bytes())
    assert msg["From"] == TEST_SENDER
    assert tuple(addr.addr_spec for addr in msg["To"].addresses) == TEST_TO
    assert tuple(addr.addr_spec for addr in msg["Cc"].addresses) == (TEST_SENDER,)
    assert "Bcc" not in msg


def test_send_once_to_exact_recipients_then_new_week(application, settings, smtp):
    smtp.quit.side_effect = TimeoutError()
    assert mail._deliver(MONDAY, settings)
    smtp.send_message.assert_called_once()
    call = smtp.send_message.call_args
    _check_regular_recipients(call)
    assert call.args[0]["Subject"] == "廠區巡檢週報｜2026/12/28 – 2027/01/01"
    _check_xlsx(call.args[0])
    assert mail._deliver(MONDAY + timedelta(hours=3), settings)
    assert smtp.send_message.call_count == 1 and smtp.login.call_count == 1
    assert _states() == ["sending", "sent"]
    assert mail._deliver(MONDAY + timedelta(weeks=1), settings)
    assert smtp.send_message.call_count == 2
    _check_regular_recipients(smtp.send_message.call_args)


@pytest.mark.parametrize("code,delay", [(454, 60), (535, 3600)])
def test_login_backoff_without_logging_contents(application, settings, smtp, monkeypatch, caplog, code, delay):
    smtp.login.side_effect = SMTPAuthenticationError(code, b"private-message")
    monkeypatch.setattr(mail, "_now", lambda: MONDAY)
    monkeypatch.setattr(mail, "sleep", Mock(side_effect=StopIteration))
    with pytest.raises(StopIteration):
        mail._run(application, settings)
    mail.sleep.assert_called_once_with(delay)
    assert "private-message" not in caplog.text and f"SMTP {code}" in caplog.text
    assert _states() == []
    smtp.send_message.assert_not_called()
    smtp.login.side_effect = None
    assert mail._deliver(MONDAY, settings)


@pytest.mark.parametrize("key,value", [("RENDER_SERVICE_ID", ""), ("PATROL_WEEKLY_SERVICE_ID", "srv-copy"),
                                       ("IS_PULL_REQUEST", "true")])
def test_copied_services_and_previews_never_start(settings, monkeypatch, key, value):
    app = Flask(__name__)
    app.config["APP_ENV"] = "production"
    monkeypatch.setenv(key, value)
    monkeypatch.setenv("PATROL_WEEKLY_PREVIEW_FOR", "2026-12-28")
    worker = Mock()
    monkeypatch.setattr(mail, "Thread", worker)
    mail.configure_weekly_mail(app)
    app.test_client().get("/healthz")
    worker.assert_not_called()


def _check_xlsx(message):
    parsed = BytesParser(policy=policy.default).parsebytes(message.as_bytes())
    files = list(parsed.iter_attachments())
    assert [f.get_filename() for f in files] == [
        "漏打查詢_20261228-20270101.xlsx", "異常追蹤_20261228-20270101.xlsx"]
    for part in files:
        assert part.get_content_type() == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        with ZipFile(BytesIO(part.get_payload(decode=True))) as xlsx:
            assert xlsx.testzip() is None and "xl/workbook.xml" in xlsx.namelist()
    for fmt in ("plain", "html"):
        assert "總務" in parsed.get_body(preferencelist=(fmt,)).get_content()


def test_failed_export_does_not_claim_or_send(application, settings, smtp, monkeypatch):
    monkeypatch.setattr("weekly_patrol_attachments.build_weekly_report", Mock(side_effect=RuntimeError()))
    with pytest.raises(RuntimeError):
        mail._deliver(MONDAY, settings)
    smtp.login.assert_not_called()
    smtp.send_message.assert_not_called()
    assert _states() == []


@pytest.mark.parametrize("suffix", ["", ":compact-rows"])
def test_preview_is_one_time_only_and_independent_of_real_run(application, settings, smtp, monkeypatch, suffix):
    preview = "2026-12-28" + suffix
    with db.session.begin():
        mail._record("preview:2026-12-28", "sent")
        if suffix:
            mail._record("preview-xlsx:2026-12-28", "sent")
    monkeypatch.setenv("PATROL_WEEKLY_PREVIEW_FOR", preview)
    monkeypatch.setattr(mail, "_now", lambda: MONDAY + timedelta(days=2))
    monkeypatch.setattr(mail, "sleep", Mock(side_effect=StopIteration))
    for _ in range(2):
        with pytest.raises(StopIteration):
            mail._run(application, settings)
    smtp.send_message.assert_called_once()
    msg = smtp.send_message.call_args.args[0]
    assert msg["To"] == msg["From"] == TEST_SENDER
    assert smtp.send_message.call_args.kwargs == {"from_addr": TEST_SENDER, "to_addrs": (TEST_SENDER,)}
    assert not msg.get("Cc") and not msg.get("Bcc")
    assert msg["Subject"] == "【測試】廠區巡檢週報｜2026/12/28 – 2027/01/01（含 Excel 附件）"
    _check_xlsx(msg)
    assert all(addr not in str(msg) for addr in TEST_TO)
    with db.session.begin():
        assert mail._last_state("preview-xlsx:" + preview) == "sent"
    assert not mail._deliver(MONDAY + timedelta(weeks=1), settings, preview_week=preview)
    smtp.send_message.assert_called_once()
    assert mail._deliver(MONDAY, settings)
    assert smtp.send_message.call_count == 2
    _check_regular_recipients(smtp.send_message.call_args)
    assert "測試" not in smtp.send_message.call_args.args[0]["Subject"]


@pytest.mark.parametrize("suffix", [":", ":bad:tag", ":bad\n", ":a@b", ":" + "x" * 33])
def test_invalid_preview_never_sends_even_on_monday(application, settings, smtp, suffix):
    assert not mail._deliver(MONDAY, settings, preview_week="2026-12-28" + suffix)
    smtp.send_message.assert_not_called()
    assert _states() == []


@pytest.mark.parametrize("failure", [
    SMTPDataError(451, b"private-error"), SMTPRecipientsRefused({TEST_TO[0]: (450, b"private-error")}),
])
def test_confirmed_full_rejection_retries(application, settings, smtp, caplog, failure):
    smtp.send_message.side_effect = [failure, {}]
    assert not mail._deliver(MONDAY, settings)
    assert mail._deliver(MONDAY + timedelta(minutes=1), settings)
    assert _states() == ["sending", "rejected", "sending", "sent"]
    assert "private-error" not in caplog.text and TEST_TO[0] not in caplog.text


@pytest.mark.parametrize("outcome,state", [
    (TimeoutError("private-error"), "uncertain"),
    ({TEST_TO[0]: (550, b"private-error")}, "partial"),
    ({TEST_SENDER: (450, b"private-error")}, "partial"),
])
def test_ambiguous_or_partial_result_never_resends_whole_mail(application, settings, smtp, caplog, outcome, state):
    smtp.send_message.side_effect = [outcome]
    assert mail._deliver(MONDAY, settings) and mail._deliver(MONDAY, settings)
    smtp.send_message.assert_called_once()
    _check_regular_recipients(smtp.send_message.call_args)
    assert _states() == ["sending", state]
    assert "private-error" not in caplog.text and TEST_TO[0] not in caplog.text and TEST_SENDER not in caplog.text


def test_interrupted_claim_prevents_replay(application, settings, smtp):
    with db.session.begin():
        mail._record("2026-12-28", "sending")
    assert mail._deliver(MONDAY, settings)
    smtp.send_message.assert_not_called()


def test_parallel_deploys_and_weekly_claim(postgres_app, settings, smtp):
    with postgres_app.app_context():
        with db.engine.begin() as other:
            assert other.scalar(select(func.pg_try_advisory_xact_lock(mail.MAIL_LOCK)))
            assert not mail._deliver(MONDAY, settings)
            smtp.send_message.assert_not_called()

    def run_worker(_):
        with postgres_app.app_context():
            return mail._deliver(MONDAY, settings)

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert any(list(pool.map(run_worker, range(4))))
    smtp.send_message.assert_called_once()
    with postgres_app.app_context():
        assert _states() == ["sending", "sent"]
