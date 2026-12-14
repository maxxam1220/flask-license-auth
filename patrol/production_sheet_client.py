"""Maintain the daily report cells of a specific Google Sheets tab."""
from datetime import date, datetime
from decimal import Decimal
import hashlib
import json
import math
import re

from production_reports import DAILY_HEADERS


METADATA_KEY = "patrol_production_daily_v1"
SHEETS_SCOPE = "https://www.googleapis.com/auth/spreadsheets"
TOKEN_URI = "https://oauth2.googleapis.com/token"
CELL_COUNT = len(DAILY_HEADERS)
FORMATS = (
    ("DATE", "yyyy-mm-dd"), None, *([("NUMBER", "#,##0")] * 3),
    *([("NUMBER", "#,##0")] * 3), ("PERCENT", "0.00%"),
)
QUANTITY_PATTERNS = {"#,##0", "#,##0.0##"}


class SheetSyncError(RuntimeError):
    """Safe to include in a scheduler log without response bodies or credentials."""


def _credentials(info):
    from google.oauth2 import service_account

    try:
        if (info.get("type") != "service_account" or info.get("token_uri", TOKEN_URI) != TOKEN_URI
                or info.get("universe_domain", "googleapis.com") != "googleapis.com"):
            raise ValueError
        options = {key: info[key] for key in ("client_email", "private_key", "private_key_id") if key in info}
        return service_account.Credentials.from_service_account_info(
            dict(options, token_uri=TOKEN_URI), scopes=[SHEETS_SCOPE])
    except Exception:
        raise SheetSyncError("Invalid Google Sheets service-account configuration.") from None


def _session(credentials):
    from google.auth.transport.requests import AuthorizedSession

    return AuthorizedSession(credentials, max_refresh_attempts=0, refresh_timeout=8)


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (Decimal, int, float)) or not math.isfinite(value):
        raise ValueError("Invalid daily report number.")
    # Sheets stores spreadsheet numbers at 15 significant decimal digits.
    return float(format(value, ".15g"))


def _report_rows(rows):
    result = {}
    for row in rows:
        if (len(row) != CELL_COUNT or not isinstance(row[0], date) or isinstance(row[0], datetime)
                or not isinstance(row[1], str) or not row[1]):
            raise ValueError("Invalid daily report row.")
        day = (row[0] - date(1899, 12, 30)).days
        values = (float(day), row[1], *(_number(value) for value in row[2:6]),
                  *(None if value is None else _number(value) for value in row[6:]))
        if values[:2] in result:
            raise ValueError("Duplicate daily report item.")
        result[values[:2]] = values
    return result


def _checkpoint(values):
    # Entire rows can be sorted by the spreadsheet's filter without changing ownership.
    records = sorted(json.dumps(row, ensure_ascii=False, separators=(",", ":")) for row in values)
    digest = hashlib.sha256("\n".join(records).encode("utf-8")).hexdigest()
    return json.dumps({"rows": len(records), "sha256": digest}, separators=(",", ":"))


def checkpoint_for_rows(rows):
    """Value for a sheet-scoped DOCUMENT metadata entry written alongside a trusted initial snapshot."""
    return _checkpoint(_report_rows(rows).values())


def _request(session, method, url, **kwargs):
    try:
        response = session.request(method, url, timeout=(4, 10), allow_redirects=False, **kwargs)
        if not 200 <= response.status_code < 300:
            raise SheetSyncError(f"Google Sheets returned HTTP {int(response.status_code)}.")
        return response.json()
    except SheetSyncError:
        raise
    except Exception:
        raise SheetSyncError("Google Sheets request failed.") from None


def _cell_value(cell):
    entered = cell.get("userEnteredValue", {})
    if not entered and not cell.get("effectiveValue"):
        return None
    if set(entered) == {"numberValue"}:
        return _number(entered["numberValue"])
    if set(entered) == {"stringValue"}:
        return entered["stringValue"]
    raise SheetSyncError("Protected cell content in the report range.")


def _write_cell(value):
    if value is None:
        return {}
    kind = "stringValue" if isinstance(value, str) else "numberValue"
    return {"userEnteredValue": {kind: value}}


def _changes(sheet_id, before, after, cells, old_count):
    """Group adjacent value changes, leaving other cell properties and outside columns alone."""
    size = max(len(before), len(after))
    blank = (None,) * CELL_COUNT
    spans = {}
    formats = {}
    for row in range(size):
        new = after[row] if row < len(after) else blank
        old = before[row] if row < len(before) else blank
        first = None
        for col in range(CELL_COUNT + 1):
            if col < CELL_COUNT and new[col] != old[col]:
                if first is None:
                    first = col
            elif first is not None:
                # Physical row zero is the header. Consecutive row spans can share a request.
                spans.setdefault((first, col), []).append((row + 1, [_write_cell(v) for v in new[first:col]]))
                first = None
        if row >= len(after):
            continue
        for col, style in enumerate(FORMATS):
            if not style:
                continue
            changed_quantity = 5 <= col <= 7 and new[col] is not None and new[col] != old[col]
            if row < old_count and not changed_quantity:
                continue
            if 5 <= col <= 7 and new[col] is not None and not new[col].is_integer():
                style = ("NUMBER", "#,##0.0##")
            existing = cells[row][col] if row < len(cells) else {}
            fmt = (existing.get("userEnteredFormat", {}).get("numberFormat")
                   or existing.get("effectiveFormat", {}).get("numberFormat") or {})
            if not fmt or (changed_quantity and fmt.get("type") == "NUMBER" and
                           fmt.get("pattern") in QUANTITY_PATTERNS and fmt["pattern"] != style[1]):
                formats.setdefault((col, style), []).append(row + 1)

    updates = []
    for (col, _), parts in spans.items():
        end = -1
        for row, values in parts:
            if row != end:
                batch_rows = []
                updates.append({"updateCells": {"start": {"sheetId": sheet_id, "rowIndex": row, "columnIndex": col},
                                                "rows": batch_rows, "fields": "userEnteredValue"}})
            batch_rows.append({"values": values})
            end = row + 1
    for (col, (kind, pattern)), indices in formats.items():
        end = -1
        for row in indices:
            if row != end:
                area = {"sheetId": sheet_id, "startColumnIndex": col, "endColumnIndex": col + 1, "startRowIndex": row}
                updates.append({"repeatCell": {"range": area, "fields": "userEnteredFormat.numberFormat",
                    "cell": {"userEnteredFormat": {"numberFormat": {"type": kind, "pattern": pattern}}}}})
            end = area["endRowIndex"] = row + 1
    return updates


class ProductionSheetClient:
    def __init__(self, credentials_info, spreadsheet_id, sheet_id=0):
        if not isinstance(spreadsheet_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", spreadsheet_id):
            raise ValueError("Invalid spreadsheet ID.")
        if type(sheet_id) is not int or sheet_id < 0:
            raise ValueError("Invalid sheet ID.")
        self.url = "https://sheets.googleapis.com/v4/spreadsheets/" + spreadsheet_id
        self.sheet_id = sheet_id
        self.credentials = _credentials(credentials_info)

    def sync(self, rows):
        desired = _report_rows(rows)
        with _session(self.credentials) as session:
            return self._sync(session, desired)

    def _sync(self, session, desired):
        fields = ("sheets(properties(sheetId,sheetType,gridProperties(rowCount,columnCount)),"
                  "developerMetadata(metadataId,metadataKey,metadataValue,location,visibility))")
        info = _request(session, "GET", self.url, params={"fields": fields})
        sheet = next((tab for tab in info.get("sheets", []) if tab.get("properties", {}).get("sheetId") == self.sheet_id), None)
        if not sheet or sheet["properties"].get("sheetType") != "GRID":
            raise SheetSyncError("Configured report tab is missing or is not a grid.")
        grid = sheet["properties"]["gridProperties"]
        if grid["columnCount"] < CELL_COUNT or grid["rowCount"] < 1:
            raise SheetSyncError("Report header range is incomplete.")
        markers = [entry for entry in sheet.get("developerMetadata", []) if entry.get("metadataKey") == METADATA_KEY]
        if (len(markers) > 1 or any(entry.get("location", {}).get("sheetId") != self.sheet_id
                or entry.get("visibility") != "DOCUMENT" for entry in markers)):
            raise SheetSyncError("Unexpected report ownership metadata.")
        marker = markers[0] if markers else None
        old_count = 0
        if marker:
            try:
                state = json.loads(marker["metadataValue"])
                old_count = state["rows"]
                if type(old_count) is not int or not 0 <= old_count < grid["rowCount"]:
                    raise ValueError
            except (KeyError, ValueError, TypeError):
                raise SheetSyncError("Invalid report ownership metadata.") from None

        limit = min(grid["rowCount"], max(old_count, len(desired)) + 1)
        data = _request(session, "POST", self.url + ":getByDataFilter",
            params={"fields": "sheets(properties(sheetId),data(startRow,startColumn,rowData(values("
                    "userEnteredValue,effectiveValue,userEnteredFormat(numberFormat),effectiveFormat(numberFormat)))))"},
            json={"dataFilters": [{"gridRange": {"sheetId": self.sheet_id, "startRowIndex": 0, "endRowIndex": limit,
                   "startColumnIndex": 0, "endColumnIndex": CELL_COUNT}}], "includeGridData": True})
        tabs = data.get("sheets", [])
        blocks = tabs[0].get("data", []) if len(tabs) == 1 and tabs[0].get("properties", {}).get("sheetId") == self.sheet_id else []
        if len(blocks) != 1 or blocks[0].get("startRow", 0) != 0 or blocks[0].get("startColumn", 0) != 0:
            raise SheetSyncError("Unexpected report grid response.")
        cells = []
        for row_data in blocks[0].get("rowData", []):
            values = row_data.get("values", [])
            cells.append((values + [{}] * CELL_COUNT)[:CELL_COUNT])
        if not cells or tuple(_cell_value(c) for c in cells[0]) != DAILY_HEADERS:
            raise SheetSyncError("Report header does not match the configured columns.")
        cells = cells[1:]
        before = [tuple(_cell_value(c) for c in row) for row in cells]
        new_stamp = _checkpoint(desired.values())
        if marker:
            if (len(before) < old_count or _checkpoint(before[:old_count]) != marker["metadataValue"]
                    or any(any(v is not None for v in row) for row in before[old_count:])):
                raise SheetSyncError("Manual changes found in the report range.")
        else:
            filled = [row for row in before if any(value is not None for value in row)]
            if filled and (before[:len(filled)] != filled or _checkpoint(filled) != new_stamp):
                raise SheetSyncError("Existing report cells do not match the initial snapshot.")
            old_count = len(filled)

        # Retain the current order of surviving rows, including user-selected sorts.
        order = [row[:2] for row in before[:old_count] if row[:2] in desired]
        retained = set(order)
        order.extend(key for key in desired if key not in retained)
        after = [desired[key] for key in order]
        requests = []
        extra = len(after) + 1 - grid["rowCount"]
        if extra > 0:
            requests.append({"appendDimension": {"sheetId": self.sheet_id, "dimension": "ROWS", "length": extra}})
        requests.extend(_changes(self.sheet_id, before, after, cells, old_count))
        if not marker and after:
            requests.append({"createDeveloperMetadata": {"developerMetadata": {
                "metadataKey": METADATA_KEY, "metadataValue": new_stamp, "visibility": "DOCUMENT",
                "location": {"sheetId": self.sheet_id}}}})
        elif marker and new_stamp != marker["metadataValue"]:
            requests.append({"updateDeveloperMetadata": {
                "dataFilters": [{"developerMetadataLookup": {"metadataId": marker["metadataId"]}}],
                "developerMetadata": {"metadataValue": new_stamp}, "fields": "metadataValue"}})
        if not requests:
            return False
        _request(session, "POST", self.url + ":batchUpdate", json={"requests": requests})
        return True
