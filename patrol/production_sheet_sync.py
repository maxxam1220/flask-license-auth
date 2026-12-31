"""Publish manufacturing batches and their output lines outside the request thread."""
import json
import logging
import os
import re
from threading import Event, Lock, Thread
from time import sleep

from flask import current_app
from sqlalchemy import func, select

from models import db
from production_reports import split_analytics_rows
from production_sheet_client import ProductionSheetClient, SEMI_SHEET_ID, SheetSyncError


logger = logging.getLogger("patrol.production_sheets")
logger.setLevel(logging.INFO)
SYNC_LOCK = 714032610322
RECONCILE_SECONDS = 900


def notify_sheet_sync():
    changed = current_app.extensions.get("production_sheet_changed")
    if changed is not None:
        changed.set()


def _publish(client):
    # A rolling deploy can briefly have two instances. Serialize their snapshots
    # without locking any account or run or blocking a browser request.
    with db.session.begin():
        if db.engine.dialect.name == "postgresql":
            if not db.session.scalar(select(func.pg_try_advisory_xact_lock(SYNC_LOCK))):
                return False
        finished, semi = split_analytics_rows()
        updated = client.sync(finished, semi)
    logger.info("Production Sheets %s, %d finished-product and %d semi-finished runs (%d semi-finished rows)",
                "updated" if updated else "verified", len(finished), sum(row[2] is not None for row in semi), len(semi))
    return True


def _run(app, client, changed):
    # Rebuild on startup and periodically to cover a restart between commit
    # and notification. A write arriving during sync leaves the event set.
    retry = 15
    while True:
        changed.clear()
        try:
            with app.app_context():
                synced = _publish(client)
        except Exception as error:
            # Transport errors may contain credential, URL or sheet details.
            reason = str(error) if isinstance(error, SheetSyncError) else type(error).__name__
            logger.warning("Production Sheets failed (%s), retry in %ds", reason, retry)
            synced = False
        if synced:
            retry = 15
            if changed.wait(RECONCILE_SECONDS):
                sleep(2)
        else:
            sleep(retry)
            retry = min(retry * 2, 300)


def configure_sheet_sync(app):
    spreadsheet_id = os.environ.get("PRODUCTION_SHEET_ID", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]+", spreadsheet_id):
        return
    url = f"https://docs.google.com/spreadsheets/d/{spreadsheet_id}/edit"
    app.config["PRODUCTION_SHEET_URL"] = f"{url}?gid=0#gid=0"
    app.config["PRODUCTION_SEMI_SHEET_URL"] = f"{url}?gid={SEMI_SHEET_ID}#gid={SEMI_SHEET_ID}"
    # Keep the configured admin link for previews, but never publish a local
    # or staging database to the company workbook, even with credentials set.
    if app.testing or app.config.get("APP_ENV") != "production":
        return
    raw = os.environ.get("PRODUCTION_SHEETS_CREDENTIALS_JSON", "")
    if not raw:
        logger.warning("Production Sheets inactive: missing PRODUCTION_SHEETS_CREDENTIALS_JSON")
        return
    try:
        info = json.loads(raw)
        if info.get("client_email") != os.environ["PRODUCTION_SHEETS_CLIENT_EMAIL"]:
            raise ValueError("Unexpected service account")
        client = ProductionSheetClient(info, spreadsheet_id, sheet_id=0)
    except Exception as error:
        logger.error("Production Sheets inactive: check service account configuration (%s)", type(error).__name__)
        return

    changed = Event()
    app.extensions["production_sheet_changed"] = changed
    startup = Lock()
    worker = Thread(target=_run, args=(app, client, changed), name="production-sheets", daemon=True)

    @app.before_request
    def start_sheet_sync():
        # Starting on first traffic also handles the platform health probe.
        # CLI migration and bootstrap processes must never start a publisher.
        if worker.ident is None:
            with startup:
                if worker.ident is None:
                    try:
                        worker.start()
                    except RuntimeError:
                        logger.error("Production Sheets could not start its background thread.")
