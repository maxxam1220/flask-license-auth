"""Management digest. Only the live web process starts the Monday scheduler."""
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
import logging
import os
import re
import smtplib
import ssl
from threading import Lock, Thread
from time import sleep

import click
from sqlalchemy import func, select

from models import AuditLog, TAIPEI, db
from weekly_patrol_message import build_weekly_message
from weekly_patrol_stats import previous_patrol_week, weekly_patrol_stats


logger = logging.getLogger("patrol.weekly_mail")
logger.setLevel(logging.INFO)
MAIL_LOCK = 714032610325
ACTION = "patrol_weekly_mail"


@dataclass(frozen=True, repr=False)
class MailSettings:
    sender: str
    recipients: tuple[str, ...]
    password: str = field(repr=False)

    @property
    def delivery_addresses(self):
        """The five managers plus the sender's copy in one SMTP submission."""
        return (*self.recipients, self.sender)

    @classmethod
    def from_environment(cls):
        sender = os.environ.get("PATROL_WEEKLY_SENDER", "").strip()
        recipients = tuple(addr.strip() for addr in os.environ.get("PATROL_WEEKLY_RECIPIENTS", "").split(","))
        password = "".join(os.environ.get("PATROL_GMAIL_APP_PASSWORD", "").split())
        if not re.fullmatch(r"[A-Za-z0-9]{16}", password):
            raise ValueError("missing or invalid PATROL_GMAIL_APP_PASSWORD")
        # No display names, external domains, duplicate or empty destinations.
        addresses = (sender, *recipients)
        if (len(recipients) != 5 or len({addr.lower() for addr in addresses}) != 6
                or any(not re.fullmatch(r"[\w+-]+(?:\.[\w+-]+)*@[\w-]+(?:\.[\w-]+)+", addr, re.ASCII)
                       for addr in addresses)
                or len({addr.split("@")[1].lower() for addr in addresses}) != 1):
            raise ValueError("check PATROL_WEEKLY_SENDER and PATROL_WEEKLY_RECIPIENTS")
        return cls(sender, recipients, password)


def _now():
    return datetime.now(TAIPEI)


def _schedule(now):
    """Due all Monday after 09:00 to allow same-day catch-up following downtime."""
    local = now.astimezone(TAIPEI)
    monday = local.date() - timedelta(days=local.weekday())
    target = datetime.combine(monday, time(9), TAIPEI)
    due = local.weekday() == 0 and local >= target
    return due, target if local < target else target + timedelta(days=7)


@contextmanager
def _gmail(settings):
    client = smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20, context=ssl.create_default_context())
    try:
        client.login(settings.sender, settings.password)
        yield client
    finally:
        # A failed QUIT must never cause another submission of an accepted email.
        with suppress(OSError):
            client.quit()
        client.close()


def _last_state(week):
    return db.session.scalar(select(AuditLog.detail).where(
        AuditLog.action == ACTION, AuditLog.target == week).order_by(AuditLog.id.desc()).limit(1))


def _record(week, state):
    db.session.add(AuditLog(action=ACTION, target=week, detail=state))


def _valid_preview(value, week):
    # A new label explicitly requests one more self-test for the same week.
    date, separator, label = value.partition(":")
    return date == week and (not separator or re.fullmatch(r"[A-Za-z0-9_-]{1,32}", label) is not None)


def _deliver(now, settings, *, preview_week=None):
    """Return True if the worker must not attempt this week again.

    The SMTP server and PostgreSQL cannot share a transaction. Commit a durable
    claim before sending, then only retry a confirmed rejection of the whole
    envelope. A crash or missing acknowledgment requires checking Sent Mail.
    """
    week = previous_patrol_week(now)[0].isoformat()
    if preview_week is not None:
        # A stale test setting must never follow the calendar or reach managers.
        if not _valid_preview(preview_week, week):
            return False
        week = f"preview-xlsx:{preview_week}"
        recipients = to_addresses = (settings.sender,)
    elif _schedule(now)[0]:
        to_addresses = settings.recipients
        recipients = settings.delivery_addresses
    else:
        return False
    with db.session.begin():
        state = _last_state(week)
        if state not in (None, "rejected"):
            if state != "sent":
                logger.warning("Weekly patrol %s still %s, automatic resend blocked", week, state)
            return True
    # Build both attachments before contacting Gmail or consuming a send slot.
    # A failed export can be retried without sending an incomplete digest.
    from weekly_patrol_attachments import build_weekly_report
    stats, attachments = build_weekly_report(now)
    message = build_weekly_message(stats, settings.sender, to_addresses)
    if preview_week is not None:
        message.replace_header("Subject", "【測試】" + str(message["Subject"]) + "（含 Excel 附件）")
    else:
        message["Cc"] = settings.sender
    for filename, content in attachments:
        message.add_attachment(content, maintype="application",
                               subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                               filename=filename)
    with _gmail(settings) as client:
        with db.session.begin():
            if db.engine.dialect.name == "postgresql":
                if not db.session.scalar(select(func.pg_try_advisory_xact_lock(MAIL_LOCK))):
                    return False
            if _last_state(week) not in (None, "rejected"):
                return True
            _record(week, "sending")
        try:
            refused = client.send_message(message, from_addr=settings.sender, to_addrs=recipients)
            state = "partial" if refused else "sent"
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError):
            state = "rejected"
        except Exception:
            # SMTP and socket errors may contain addresses or credentials.
            state = "uncertain"
        with db.session.begin():
            _record(week, state)
        if state == "sent":
            logger.info("Weekly patrol %s accepted by Gmail (%d recipients)", week, len(recipients))
        elif state == "rejected":
            logger.error("Weekly patrol %s rejected by Gmail, no recipients accepted", week)
        else:
            logger.error("Weekly patrol %s %s, check Sent Mail before any further action", week, state)
        return state != "rejected"


def _run(app, settings):
    # A date-scoped preview is explicit, once only and always addressed to self.
    preview_week = os.environ.get("PATROL_WEEKLY_PREVIEW_FOR", "")
    now = _now()
    if _valid_preview(preview_week, previous_patrol_week(now)[0].isoformat()):
        try:
            with app.app_context():
                _deliver(now, settings, preview_week=preview_week)
        except Exception as error:
            logger.error("Weekly patrol preview failed (%s)", type(error).__name__)
    elif not _schedule(now)[0]:
        try:
            with _gmail(settings):
                logger.info("Weekly patrol Gmail login verified, no email sent")
        except Exception as error:
            logger.error("Weekly patrol Gmail login check failed (%s)", type(error).__name__)
    retry, checked = 60, None
    while True:
        now = _now()
        due, next_run = _schedule(now)
        if due and checked != now.date():
            try:
                with app.app_context():
                    done = _deliver(now, settings)
            except smtplib.SMTPAuthenticationError as error:
                logger.error("Weekly patrol authentication failed (SMTP %d)", error.smtp_code)
                # A permanent failure needs corrected settings and a redeploy.
                done = error.smtp_code >= 500
            except Exception as error:
                logger.error("Weekly patrol delivery check failed (%s)", type(error).__name__)
                done = False
            if not done:
                sleep(retry)
                retry = min(retry * 2, 1800)
                continue
            checked = now.date()
        retry = 60
        # Wake at 09:00 itself even if the process started mid-minute.
        sleep(max(1, min(3600, (next_run - _now()).total_seconds())))


def configure_weekly_mail(app):
    @app.cli.command("weekly-patrol-preview")
    def preview():
        """Print last week's plain text only. No SMTP connection or claims."""
        msg = build_weekly_message(weekly_patrol_stats(_now()), "preview@example.invalid",
                                   ("preview@example.invalid",))
        click.echo(msg.get_body(preferencelist=("plain",)).get_content())

    if (app.testing or app.config.get("APP_ENV") != "production" or app.config.get("DEMO_MODE")
            or os.environ.get("PATROL_WEEKLY_MAIL") != "1"):
        return
    if (not os.environ.get("RENDER_SERVICE_ID")
            or os.environ["RENDER_SERVICE_ID"] != os.environ.get("PATROL_WEEKLY_SERVICE_ID")
            or os.environ.get("IS_PULL_REQUEST") == "true"):
        logger.warning("Weekly patrol inactive outside the designated service")
        return
    try:
        settings = MailSettings.from_environment()
    except ValueError as error:
        logger.error("Weekly patrol inactive (%s)", error)
        return
    startup = Lock()
    worker = Thread(target=_run, args=(app, settings), name="patrol-weekly-mail", daemon=True)

    @app.before_request
    def start_weekly_mail():
        # Includes the Render health probe. CLI migrations never start threads.
        if worker.ident is None:
            with startup:
                if worker.ident is None:
                    try:
                        worker.start()
                        logger.info("Weekly patrol scheduler active: Mon 09:00 Asia/Taipei, %d recipients",
                                    len(settings.delivery_addresses))
                    except RuntimeError:
                        logger.error("Weekly patrol scheduler could not start")
