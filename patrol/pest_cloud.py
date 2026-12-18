"""Publish pest inspections to their designated Google Sheet and private Drive folder."""
import hashlib
import json
import re
from datetime import datetime, timezone
from uuid import UUID, uuid4

from models import TAIPEI
from production_sheet_client import SHEETS_SCOPE, SheetSyncError, _credentials, _session


DRIVE_SCOPE = "https://www.googleapis.com/auth/drive"
FILES_URL = "https://www.googleapis.com/drive/v3/files"
UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"
FILE_FIELDS = "id,parents,trashed,mimeType,size,md5Checksum"
SHARED_DRIVE_ID = "0AKOiFUsIZZ0hUk9PVA"
TABS = {"box": (0, "捕鼠盒"), "lamp": (1459867441, "捕蟲燈"), "bait": (681895352, "鼠餌站")}


class AmbiguousWriteError(SheetSyncError):
    """An append may still be running. Allow it to settle before checking its ID again."""


def _headers(kind):
    cleanliness, replacement = ("清潔", "更換黏蚊紙") if kind == "lamp" else ("盒內清潔", "更換黏鼠板或補充鼠餌")
    return ("檢查時間", "設備編號", "位置", "外觀良好", "整體完整", cleanliness, replacement, "檢查員", "備註",
            "照片 1", "照片 2", "照片 3", "紀錄識別碼")


def _google_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value):
        raise ValueError("Invalid Google resource ID.")
    return value


def _request(session, method, url, *, allow_conflict=False, **kwargs):
    """Surface only status codes. Google errors may include private request details."""
    try:
        response = session.request(method, url, timeout=(4, 30), allow_redirects=False, **kwargs)
        if not (200 <= response.status_code < 300 or allow_conflict and response.status_code == 409):
            raise SheetSyncError(f"Google returned HTTP {response.status_code}.")
        return response
    except SheetSyncError:
        raise
    except Exception:
        raise SheetSyncError("Google request failed.") from None


def _json(response):
    try:
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError
        return body
    except (TypeError, ValueError):
        raise SheetSyncError("Unexpected Google response.") from None


def _multipart(metadata, mime_type, content):
    boundary = "pest_" + uuid4().hex
    marker = ("--" + boundary).encode("ascii")
    data = b"\r\n".join([
        marker, b"Content-Type: application/json; charset=UTF-8", b"",
        json.dumps(metadata, ensure_ascii=False).encode("utf-8"),
        marker, ("Content-Type: " + mime_type).encode("ascii"), b"", content,
        marker + b"--", b"",
    ])
    return {"Content-Type": "multipart/related; boundary=" + boundary}, data


def _text(value):
    return {"userEnteredValue": {"stringValue": value}}


def _record_cells(record, file_ids, *, chips=True):
    instant = record.created_at
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    local = instant.astimezone(TAIPEI).replace(tzinfo=None, microsecond=0)
    serial = (local - datetime(1899, 12, 30)).total_seconds() / 86400
    date_cell = {"userEnteredValue": {"numberValue": serial}, "userEnteredFormat": {
        "numberFormat": {"type": "DATE_TIME", "pattern": "yyyy-mm-dd hh:mm:ss"}}}
    answers = record.answers
    if not isinstance(answers, (list, tuple)) or len(answers) != 4 or any(type(v) is not bool for v in answers):
        raise ValueError("Invalid pest inspection answers.")
    values = [record.code, record.location, *("是" if v else "否" for v in answers), record.inspector, record.note or ""]
    cells = [date_cell, *(_text(v) for v in values)]
    for index, file_id in enumerate(file_ids, 1):
        uri = "https://drive.google.com/file/d/" + file_id + "/view"
        if chips:
            cells.append({**_text("@"), "chipRuns": [{"startIndex": 0,
                          "chip": {"richLinkProperties": {"uri": uri}}}]})
        else:
            cells.append({**_text(f"照片 {index}"), "userEnteredFormat": {"textFormat": {"link": {"uri": uri}}}})
    cells.extend({} for _ in range(3 - len(file_ids)))
    return [*cells, _text(record.submission_id)]


def _entered_string(cell):
    return cell.get("userEnteredValue", {}).get("stringValue")


class PestCloud:
    def __init__(self, credentials_info, spreadsheet_id, folder_id):
        self.sheets_url = "https://sheets.googleapis.com/v4/spreadsheets/" + _google_id(spreadsheet_id)
        self.folder_id = _google_id(folder_id)
        self.credentials = _credentials(credentials_info).with_scopes([SHEETS_SCOPE, DRIVE_SCOPE])

    def verify_access(self):
        with _session(self.credentials) as session:
            folder = _json(_request(session, "GET", FILES_URL + "/" + self.folder_id,
                params={"supportsAllDrives": "true", "fields": "id,mimeType,driveId,trashed,capabilities(canAddChildren)"}))
            if (folder.get("id") != self.folder_id or folder.get("mimeType") != "application/vnd.google-apps.folder"
                    or folder.get("driveId") != SHARED_DRIVE_ID or folder.get("trashed")
                    or folder.get("capabilities", {}).get("canAddChildren") is not True):
                raise SheetSyncError("Drive destination must be a writable folder in the designated shared drive.")
            for kind in TABS:
                self._previous_submission(session, kind, None)

    def generate_ids(self, count):
        if type(count) is not int or not 1 <= count <= 1000:
            raise ValueError("Invalid number of photo IDs.")
        with _session(self.credentials) as session:
            response = _request(session, "GET", FILES_URL + "/generateIds",
                                params={"count": count, "space": "drive", "type": "files"})
            ids = _json(response).get("ids")
            if not isinstance(ids, list) or len(ids) != count:
                raise SheetSyncError("Drive did not allocate a photo ID.")
            try:
                ids = [_google_id(file_id) for file_id in ids]
            except ValueError:
                raise SheetSyncError("Drive returned an invalid photo ID.") from None
            if len(set(ids)) != count:
                raise SheetSyncError("Drive returned duplicate photo IDs.")
            return ids

    def upload(self, file_id, filename, data):
        """Use the ID stored by the caller before upload, including after a lost reply."""
        file_id = _google_id(file_id)
        if not isinstance(data, bytes) or not data or not isinstance(filename, str) or not filename.strip():
            raise ValueError("Invalid inspection photo.")
        mime_type = "image/jpeg"
        metadata = {"id": file_id, "name": filename, "parents": [self.folder_id], "mimeType": mime_type}
        headers, body = _multipart(metadata, mime_type, data)
        expected_checksum = hashlib.md5(data, usedforsecurity=False).hexdigest()
        with _session(self.credentials) as session:
            response = _request(session, "POST", UPLOAD_URL, headers=headers, data=body, allow_conflict=True,
                                params={"uploadType": "multipart", "supportsAllDrives": "true", "fields": FILE_FIELDS})
            if response.status_code == 409:
                response = _request(session, "GET", FILES_URL + "/" + file_id,
                                    params={"supportsAllDrives": "true", "fields": FILE_FIELDS})
            saved = _json(response)
            if (saved.get("id") != file_id or saved.get("parents") != [self.folder_id] or saved.get("trashed")
                    or saved.get("mimeType") != mime_type or saved.get("size") != str(len(data))
                    or saved.get("md5Checksum") != expected_checksum):
                raise SheetSyncError("Stored Drive photo differs from the pending photo.")

    def download(self, file_id):
        with _session(self.credentials) as session:
            response = _request(session, "GET", FILES_URL + "/" + _google_id(file_id),
                                params={"alt": "media", "supportsAllDrives": "true"})
            return response.content

    def _previous_submission(self, session, kind, submission_id):
        sheet_id, title = TABS[kind]
        header = {"sheetId": sheet_id, "startRowIndex": 0, "endRowIndex": 2,
                  "startColumnIndex": 0, "endColumnIndex": 13}
        ids = {"sheetId": sheet_id, "startRowIndex": 2, "startColumnIndex": 12, "endColumnIndex": 13}
        ranges = (header,) if submission_id is None else (header, ids)
        response = _request(session, "POST", self.sheets_url + ":getByDataFilter",
            params={"fields": "sheets(properties(sheetId,title,sheetType),data(startRow,startColumn,rowData(values(userEnteredValue))))"},
            json={"includeGridData": True, "dataFilters": [{"gridRange": r} for r in ranges]})
        sheets = _json(response).get("sheets", [])
        if len(sheets) != 1 or sheets[0].get("properties") != {"sheetId": sheet_id, "sheetType": "GRID", "title": title}:
            raise SheetSyncError("Pest inspection tab does not match configuration.")
        blocks = {(b.get("startRow", 0), b.get("startColumn", 0)): b.get("rowData", []) for b in sheets[0].get("data", [])}
        # Google omits trailing empty cells and rows. Require an explicit ID-column range.
        if (0, 0) not in blocks or (submission_id is not None and (2, 12) not in blocks):
            raise SheetSyncError("Pest inspection grid response is incomplete.")
        first_rows = [[_entered_string(c) for c in row.get("values", [])] for row in blocks[0, 0]]
        if (len(first_rows) != 2 or not first_rows[0] or first_rows[0][0] != "病媒巡檢"
                or tuple(first_rows[1]) != _headers(kind)):
            raise SheetSyncError("Pest inspection headers differ from the configured columns.")
        if submission_id is None:
            return False
        matches = sum(any(_entered_string(c) == submission_id for c in row.get("values", [])) for row in blocks[2, 12])
        if matches > 1:
            raise SheetSyncError("Duplicate pest submission IDs found in the destination tab.")
        return matches == 1

    def append(self, record):
        """Append after the final populated row. The publisher serializes calls with its database lock."""
        sheet_id, _ = TABS[record.kind]
        if str(UUID(record.submission_id)) != record.submission_id:
            raise ValueError("Invalid pest submission ID.")
        file_ids = [_google_id(p.drive_id) for p in record.photos]
        if len(file_ids) > 3 or len(set(file_ids)) != len(file_ids):
            raise ValueError("Invalid number of distinct inspection photos.")
        with _session(self.credentials) as session:
            if self._previous_submission(session, record.kind, record.submission_id):
                return
            for chips in (True, False):
                cells = _record_cells(record, file_ids, chips=chips)
                payload = {"requests": [{"appendCells": {"sheetId": sheet_id, "rows": [{"values": cells}],
                            "fields": "userEnteredValue,userEnteredFormat,chipRuns" if chips else "userEnteredValue,userEnteredFormat"}}]}
                response = self._append_cells(session, payload, allow_chip_fallback=chips and bool(file_ids))
                if response:
                    return

    def _append_cells(self, session, payload, *, allow_chip_fallback):
        # A rejected batch is atomic. Only retry with hyperlinks after an explicit
        # chip-specific rejection, never after a timeout or ambiguous server error.
        try:
            response = session.request("POST", self.sheets_url + ":batchUpdate", json=payload,
                                       timeout=(4, 30), allow_redirects=False)
        except Exception:
            raise AmbiguousWriteError("Google Sheets append outcome unknown.") from None
        if 200 <= response.status_code < 300:
            return True
        if response.status_code == 408 or response.status_code >= 500:
            raise AmbiguousWriteError(f"Google Sheets append outcome unknown (HTTP {response.status_code}).")
        if allow_chip_fallback and response.status_code in (400, 403):
            reason = str(_json(response).get("error", {}).get("message", "")).lower()
            if any(word in reason for word in ("chip", "richlink", "rich link")):
                return False
        raise SheetSyncError(f"Google returned HTTP {response.status_code}.")
