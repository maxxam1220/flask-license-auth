"""Deliver durable pest checks to Drive and Sheets outside HTTP requests."""
from datetime import timedelta, timezone
import json
import logging
import os
from threading import Event, Lock, Thread
from time import sleep

from flask import current_app
from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from models import db, TAIPEI, utcnow
from pest_catalog import KINDS
from pest_cloud import AmbiguousWriteError, PestCloud, SHARED_DRIVE_ID
from pest_models import PestRecord
from production_sheet_client import SheetSyncError


logger = logging.getLogger("patrol.pest_sync")
logger.setLevel(logging.INFO)
SYNC_LOCK = 714032610323
SHEET_ID = "14tEP-q9tDyL4fMpuiZ9lFeg6b9W8rXcui4m4eKjL3tA"
SERVICE_ACCOUNT = "pest-patrol-uploader@patrol-inspection.iam.gserviceaccount.com"


def notify_pest_sync():
    changed = current_app.extensions.get("pest_changed")
    if changed is not None:
        changed.set()


def load_photo(photo):
    if photo.data is not None:
        return photo.data
    # A background commit may have offloaded the bytes since the metadata query.
    if not photo.drive_id:
        db.session.refresh(photo, ["drive_id"])
    cloud = current_app.extensions.get("pest_cloud")
    if cloud is None or not photo.drive_id:
        raise OSError("Photo storage unavailable")
    file_id, expected_size = photo.drive_id, photo.size_bytes
    db.session.remove()
    try:
        payload = cloud.download(file_id)
    except SheetSyncError:
        raise OSError("Could not fetch the inspection photo") from None
    if len(payload) != expected_size or not payload.startswith(b"\xff\xd8\xff"):
        raise OSError("Unexpected inspection photo")
    return payload


def _photos_ready(record, cloud):
    """Commit each phase before the next. A restart reuses the same external IDs."""
    pending = [photo for photo in record.photos if not photo.drive_id]
    if pending:
        for photo, file_id in zip(pending, cloud.generate_ids(len(pending)), strict=True):
            photo.drive_id = file_id
        return False

    stamp = record.created_at.replace(tzinfo=timezone.utc).astimezone(TAIPEI)
    for index, photo in enumerate(record.photos, 1):
        if photo.data is not None:
            filename = f"{stamp:%Y%m%d_%H%M%S}_{KINDS[record.kind]}_{record.code}_{record.id}_{index}.jpg"
            cloud.upload(photo.drive_id, filename, photo.data)
            photo.data = None
            return False
    return True


def _retry(record, error):
    delay = min(15 * 2 ** min(record.attempts, 6), 900)
    if isinstance(error, AmbiguousWriteError):
        delay = max(delay, 200)
    record.attempts += 1
    record.retry_at = utcnow() + timedelta(seconds=delay)
    reason = str(error) if isinstance(error, SheetSyncError) else type(error).__name__
    logger.warning("Pest sync pending (%s); retry in %ds.", reason, delay)


def _publish_next(cloud):
    """One short, serialized piece of work per transaction, including during rolling deploys."""
    with db.session.begin():
        if db.engine.dialect.name == "postgresql":
            if not db.session.scalar(select(func.pg_try_advisory_xact_lock(SYNC_LOCK))):
                return False
        record = db.session.scalar(select(PestRecord).options(selectinload(PestRecord.photos)).where(
            PestRecord.synced_at.is_(None), or_(PestRecord.retry_at.is_(None), PestRecord.retry_at <= utcnow())
        ).order_by(PestRecord.id).limit(1))
        if record is None:
            return False
        try:
            if not _photos_ready(record, cloud):
                return True
        except Exception as error:
            _retry(record, error)
            return True
        # Persist the wait BEFORE sending the append. If this process exits while
        # Google is applying the change, its replacement must wait to check the UUID.
        record_id = record.id
        record.retry_at = lease = utcnow() + timedelta(minutes=5)

    with db.session.begin():
        record = db.session.scalar(select(PestRecord).where(
            PestRecord.id == record_id, PestRecord.synced_at.is_(None), PestRecord.retry_at == lease
        ).with_for_update())
        if record is None:
            return True
        try:
            cloud.append(record)
        except Exception as error:
            _retry(record, error)
        else:
            record.synced_at = utcnow()
            record.retry_at = None
            logger.info("Pest check delivered to Sheets; %d photo(s).", len(record.photos))
    return True


def _run(app, cloud, changed):
    try:
        cloud.verify_access()
        logger.info("Pest sync verified three sheet tabs and writable shared drive.")
    except Exception as error:
        reason = str(error) if isinstance(error, SheetSyncError) else type(error).__name__
        logger.warning("Pest cloud preflight failed (%s).", reason)
    while True:
        changed.clear()
        try:
            with app.app_context():
                if _publish_next(cloud):
                    continue
                next_due = db.session.scalar(select(func.min(PestRecord.retry_at)).where(PestRecord.synced_at.is_(None)))
            timeout = max(1, min(300, (next_due - utcnow()).total_seconds())) if next_due else 300
            changed.wait(timeout)
        except Exception as error:
            logger.warning("Pest sync worker will retry (%s).", type(error).__name__)
            sleep(15)


def configure_pest_sync(app):
    app.config["PEST_SHEET_URL"] = f"https://docs.google.com/spreadsheets/d/{SHEET_ID}/edit?gid=681895352#gid=681895352"
    if app.testing:
        return
    # Use the existing manufacturing deployment secret. Never read a key from
    # a repository, or publish a local demo database into the company workbook.
    if app.config["APP_ENV"] != "production":
        return
    try:
        info = json.loads(os.environ["PRODUCTION_SHEETS_CREDENTIALS_JSON"])
        if info.get("client_email") != SERVICE_ACCOUNT or info["client_email"] != os.environ["PRODUCTION_SHEETS_CLIENT_EMAIL"]:
            raise ValueError("Unexpected service account")
        cloud = PestCloud(info, SHEET_ID, SHARED_DRIVE_ID)
    except Exception as error:
        logger.error("Pest sync inactive: check service account (%s).", type(error).__name__)
        return
    app.extensions["pest_cloud"] = cloud
    changed = app.extensions["pest_changed"] = Event()
    startup = Lock()
    worker = Thread(target=_run, args=(app, cloud, changed), name="pest-cloud", daemon=True)

    @app.before_request
    def start_pest_sync():
        if worker.ident is None:
            with startup:
                if worker.ident is None:
                    try:
                        worker.start()
                    except RuntimeError:
                        logger.error("Pest sync could not start its background thread.")
