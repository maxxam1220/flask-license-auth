"""Publish committed scale events to the designated Google Sheets ledger."""
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from threading import Event, Lock, Thread
from time import sleep
from uuid import UUID

from flask import current_app
from sqlalchemy import func, or_, select

from models import TAIPEI, db, utcnow
from production_sheet_client import SheetSyncError, _credentials, _request, _session, _write_cell
from scale_models import ScaleEvent


logger = logging.getLogger("patrol.scale_sync")
logger.setLevel(logging.INFO)
SHEET_ID = "1IJhl-7jvFODalNg59qczaUyBx0bwWutN6gHZK5PUr8U"
TAB_ID = 0
TAB_NAME = "磅秤借還紀錄"
HEADER_ROW = 1
HEADERS = ("操作時間（台北）", "動作", "磅秤編號", "磅秤名稱", "借用人帳號", "借用人姓名",
           "操作人帳號", "操作人姓名", "借用時間", "充電完成時間", "事件識別碼")
SERVICE_ACCOUNT = "pest-patrol-uploader@patrol-inspection.iam.gserviceaccount.com"


def _date_cell(stamp):
    if stamp is None:
        return {}
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    local = stamp.astimezone(TAIPEI).replace(tzinfo=None, microsecond=0)
    serial = (local - datetime(1899, 12, 30)).total_seconds() / 86400
    return {**_write_cell(serial), "userEnteredFormat": {
        "numberFormat": {"type": "DATE_TIME", "pattern": "yyyy-mm-dd hh:mm:ss"}}}


def _event_cells(event):
    # Use the names recorded at the time of the transaction. The accounts
    # and scale may already have changed by the time a failed sync retries.
    action = {"borrow": "借用", "return": "歸還／充電"}[event.action]
    text = (action, event.scale_number, event.scale_name, event.borrower_username,
            event.borrower_name, event.actor_username, event.actor_name)
    return [_date_cell(event.created_at), *map(_write_cell, text), _date_cell(event.borrowed_at),
            _date_cell(event.charging_until), _write_cell(event.submission_id)]


class ScaleSheetClient:
    url = f"https://sheets.googleapis.com/v4/spreadsheets/{SHEET_ID}"

    def __init__(self, credentials_info):
        self.credentials = _credentials(credentials_info)

    def verify_access(self):
        with _session(self.credentials) as session:
            self._already_sent(session, None)

    def _already_sent(self, session, submission_id):
        header = {"sheetId": TAB_ID, "startRowIndex": HEADER_ROW - 1, "endRowIndex": HEADER_ROW,
                  "startColumnIndex": 0, "endColumnIndex": len(HEADERS)}
        filters = [{"gridRange": header}]
        if submission_id:
            filters.append({"gridRange": {"sheetId": TAB_ID, "startRowIndex": HEADER_ROW,
                            "startColumnIndex": len(HEADERS) - 1, "endColumnIndex": len(HEADERS)}})
        data = _request(session, "POST", self.url + ":getByDataFilter",
            params={"fields": "sheets(properties(sheetId,title,sheetType),data(startRow,startColumn,rowData(values(userEnteredValue))))"},
            json={"includeGridData": True, "dataFilters": filters})
        sheets = data.get("sheets", [])
        expected = {"sheetId": TAB_ID, "title": TAB_NAME, "sheetType": "GRID"}
        if len(sheets) != 1 or sheets[0].get("properties") != expected:
            raise SheetSyncError("Unexpected scale ledger tab.")
        blocks = {(block.get("startRow", 0), block.get("startColumn", 0)): block.get("rowData", [])
                  for block in sheets[0].get("data", [])}
        rows = blocks.get((HEADER_ROW - 1, 0), [])
        if len(rows) != 1 or tuple(c.get("userEnteredValue", {}).get("stringValue")
                                   for c in rows[0].get("values", [])) != HEADERS:
            raise SheetSyncError("Unexpected scale ledger headers.")
        if not submission_id:
            return False
        ids = blocks.get((HEADER_ROW, len(HEADERS) - 1))
        if ids is None:
            raise SheetSyncError("Missing scale event ID column.")
        matches = sum(cell.get("userEnteredValue", {}).get("stringValue") == submission_id
                      for row in ids for cell in row.get("values", []))
        if matches > 1:
            raise SheetSyncError("Duplicate scale event IDs.")
        return matches == 1

    def append(self, event):
        if str(UUID(event.submission_id)) != event.submission_id:
            raise ValueError("Invalid scale event ID.")
        with _session(self.credentials) as session:
            if self._already_sent(session, event.submission_id):
                return
            # Send the entire row including the event ID in one atomic append.
            # Explicit stringValue fields preserve zeroes and treat =... as text.
            append = {"sheetId": TAB_ID, "rows": [{"values": _event_cells(event)}],
                      "fields": "userEnteredValue,userEnteredFormat.numberFormat"}
            _request(session, "POST", self.url + ":batchUpdate", json={"requests": [{"appendCells": append}]})


def notify_scale_sync():
    changed = current_app.extensions.get("scale_changed")
    if changed is not None:
        changed.set()


def _publish_next(client):
    # Reserve one committed event before contacting Google. If the process
    # dies during a write, the replacement waits before checking its ID.
    with db.session.begin():
        event = db.session.scalar(select(ScaleEvent).where(
            ScaleEvent.synced_at.is_(None), or_(ScaleEvent.retry_at.is_(None), ScaleEvent.retry_at <= utcnow())
        ).order_by(ScaleEvent.id).limit(1).with_for_update(skip_locked=True))
        if event is None:
            return False
        key = event.id
        event.retry_at = lease = utcnow() + timedelta(minutes=5)

    with db.session.begin():
        event = db.session.scalar(select(ScaleEvent).where(
            ScaleEvent.id == key, ScaleEvent.synced_at.is_(None), ScaleEvent.retry_at == lease
        ).with_for_update())
        if event is None:
            return True
        try:
            client.append(event)
        except Exception as error:
            # A lost response can still mean a successful write. Let the
            # operation settle before re-reading the ID and attempting again.
            delay = min(300 * 2 ** min(event.attempts, 2), 900)
            event.retry_at = utcnow() + timedelta(seconds=delay)
            event.attempts += 1
            reason = str(error) if isinstance(error, SheetSyncError) else type(error).__name__
            logger.warning("Scale sync pending (%s), retry in %ds.", reason, delay)
        else:
            event.synced_at = utcnow()
            event.retry_at = None
            logger.info("Scale event delivered to Sheets.")
    return True


def _run(app, client, changed):
    try:
        client.verify_access()
        logger.info("Scale sync verified ledger tab and headers.")
    except Exception as error:
        reason = str(error) if isinstance(error, SheetSyncError) else type(error).__name__
        logger.warning("Scale ledger preflight failed (%s).", reason)
    while True:
        changed.clear()
        try:
            with app.app_context():
                if _publish_next(client):
                    continue
                due = db.session.scalar(select(func.min(ScaleEvent.retry_at)).where(ScaleEvent.synced_at.is_(None)))
            changed.wait(max(1, min(300, (due - utcnow()).total_seconds())) if due else 300)
        except Exception as error:
            logger.warning("Scale sync worker will retry (%s).", type(error).__name__)
            sleep(15)


def configure_scale_sync(app):
    app.config["SCALE_SHEET_URL"] = f"https://docs.google.com/spreadsheets/d/{SHEET_ID}/edit?gid={TAB_ID}#gid={TAB_ID}"
    if app.testing or app.config["APP_ENV"] != "production":
        return
    try:
        info = json.loads(os.environ["PRODUCTION_SHEETS_CREDENTIALS_JSON"])
        if info.get("client_email") != SERVICE_ACCOUNT or info["client_email"] != os.environ["PRODUCTION_SHEETS_CLIENT_EMAIL"]:
            raise ValueError("Unexpected service account")
        client = ScaleSheetClient(info)
    except Exception as error:
        logger.error("Scale sync inactive: check service account (%s).", type(error).__name__)
        return

    changed = app.extensions["scale_changed"] = Event()
    startup = Lock()
    worker = Thread(target=_run, args=(app, client, changed), name="scale-sheets", daemon=True)

    @app.before_request
    def start_scale_sync():
        # Only the web service starts publishers, never migrations or CLI tools.
        if worker.ident is None:
            with startup:
                if worker.ident is None:
                    try:
                        worker.start()
                    except RuntimeError:
                        logger.error("Scale sync could not start its background thread.")
