"""Publish production records to independently verified tabs in one Sheets transaction."""
from collections import Counter
from datetime import date, datetime
from decimal import Decimal
import hashlib
import json
import math
from operator import itemgetter
import re

from production_models import KIND_LABELS
from production_reports import DAILY_HEADERS, SEMI_HEADERS


METADATA_KEY = "patrol_production_daily_v1"
SEMI_METADATA_KEY = "patrol_production_semi_v1"
SEMI_SHEET_ID = 27081234
SHEETS_SCOPE = "https://www.googleapis.com/auth/spreadsheets"
TOKEN_URI = "https://oauth2.googleapis.com/token"
CELL_COUNT = len(DAILY_HEADERS)
# Only the cloud tab moves loss from L to J. Keep checkpoints and the XLSX
# export in report order so a native column move does not invalidate ownership.
_loss_first = itemgetter(*range(9), 11, 9, 10)
_report_order = itemgetter(*range(9), 10, 11, 9)
VERSION = 3
# v1 contained daily totals in A:I. v2 added elapsed time and individual rows.
REPORT_WIDTHS = {1: 9, 2: 10, VERSION: CELL_COUNT}
# The XLSX still includes legacy quantities. In Sheets, v2 ends at M (工時).
SEMI_WIDTHS = {1: len(SEMI_HEADERS), 2: 13}
FORMATS = (
    ("DATE", "yyyy-mm-dd"), None, *([("NUMBER", "#,##0")] * 3),
    *([("NUMBER", "#,##0")] * 3), ("PERCENT", "0.00%"), ("TIME", "[h]:mm:ss"),
    None, ("PERCENT", "0.00%"),
)
SEMI_FORMATS = (
    ("DATE", "yyyy-mm-dd"), None, *([("NUMBER", "#,##0")] * 5), ("PERCENT", "0.00%"),
    None, ("NUMBER", "#,##0"), None, ("NUMBER", "#,##0"), ("TIME", "[h]:mm:ss"),
    *([("NUMBER", "#,##0")] * 3), ("PERCENT", "0.00%"), ("PERCENT", "0.00%"),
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
    result = []
    for row in rows:
        if (len(row) != CELL_COUNT or not isinstance(row[0], date) or isinstance(row[0], datetime)
                or not isinstance(row[1], str) or not row[1] or row[10] not in KIND_LABELS.values()):
            raise ValueError("Invalid daily report row.")
        loss = None if row[11] is None else _number(row[11])
        if loss is not None and (row[10] != KIND_LABELS["semi"] or row[2] != 1 or not 0 <= loss <= 1):
            raise ValueError("Invalid production loss rate.")
        day = (row[0] - date(1899, 12, 30)).days
        values = (float(day), row[1], *(_number(value) for value in row[2:6]),
                  *(None if value is None else _number(value) for value in row[6:10]), row[10], loss)
        result.append(values)
    return result


def _semi_rows(rows):
    result = []
    batch = None
    for row in rows:
        if (len(row) != len(SEMI_HEADERS) or not isinstance(row[0], date) or isinstance(row[0], datetime)
                or not isinstance(row[1], str) or not row[1]):
            raise ValueError("Invalid semi-finished report row.")
        continuation = tuple(row[2:4]) == (None, None)
        if continuation:
            if (batch != row[:2] or any(v is not None for v in (*row[4:8], *row[12:]))
                    or any(v is None for v in row[8:12])):
                raise ValueError("Invalid additional output row.")
        elif tuple(row[2:4]) not in ((0, 1), (1, 0)):
            raise ValueError("Invalid semi-finished report row.")
        # Old runs have unitless quantities in N:R. Never infer KG or output
        # from them, including while an old run is still in progress.
        elif row[13] is not None:
            if any(v is not None for v in row[4:11]):
                raise ValueError("Mixed old and new semi-finished quantities.")
        elif (any(v is not None for v in row[13:]) or any(v is None for v in row[4:8])
              or (row[2] and any(v is None for v in row[8:12]))
              or (row[3] and any(v is not None for v in row[8:12]))):
            raise ValueError("Invalid material report row.")
        if not continuation:
            batch = row[:2] if row[2] and row[13] is None else None
        for text in (row[8], row[10]):
            if text is not None and (not isinstance(text, str) or not text):
                raise ValueError("Invalid output name or unit.")
        day = (row[0] - date(1899, 12, 30)).days
        values = (float(day), row[1], *(v if v is None or i in (8, 10) else _number(v)
                                       for i, v in enumerate(row[2:], 2)))
        if any(values[i] is not None and not 0 <= values[i] <= 1 for i in (7, 16, 17)):
            raise ValueError("Invalid semi-finished report rate.")
        result.append(values)
    return result


def _checkpoint(values, *, version=VERSION):
    # Entire rows can be sorted by the spreadsheet's filter without changing ownership.
    records = sorted(json.dumps(row, ensure_ascii=False, separators=(",", ":")) for row in values)
    digest = hashlib.sha256("\n".join(records).encode("utf-8")).hexdigest()
    state = {"rows": len(records), "sha256": digest}
    if version != 1:
        state["version"] = version
    return json.dumps(state, separators=(",", ":"))


def checkpoint_for_rows(rows):
    """Value for a sheet-scoped DOCUMENT metadata entry written alongside a trusted initial snapshot."""
    return _checkpoint(_report_rows(rows))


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


def _report_tab(info, sheet_id, key):
    sheet = next((tab for tab in info.get("sheets", []) if tab.get("properties", {}).get("sheetId") == sheet_id), None)
    if not sheet or sheet["properties"].get("sheetType") != "GRID":
        raise SheetSyncError("Configured report tab is missing or is not a grid.")
    markers = [entry for entry in sheet.get("developerMetadata", [])
               if entry.get("metadataKey") in (METADATA_KEY, SEMI_METADATA_KEY)]
    if len(markers) > 1:
        raise SheetSyncError("Duplicate report ownership metadata.")
    marker = markers[0] if markers else None
    if marker:
        location = marker.get("location", {})
        if (marker["metadataKey"] != key or location.get("sheetId") != sheet_id
                or location.get("locationType") != "SHEET" or type(marker.get("metadataId")) is not int
                or marker.get("visibility") != "DOCUMENT"):
            raise SheetSyncError("Unexpected report ownership metadata.")
    return sheet, marker


def _changes(sheet_id, before, after, cells, old_count, old_width, formats_by_column, quantity_columns):
    """Group adjacent value changes, leaving other cell properties and outside columns alone."""
    size = max(len(before), len(after))
    width = len(formats_by_column)
    blank = (None,) * width
    spans = {}
    formats = {}
    for row in range(size):
        new = after[row] if row < len(after) else blank
        old = before[row] if row < len(before) else blank
        first = None
        for col in range(width + 1):
            if col < width and new[col] != old[col]:
                if first is None:
                    first = col
            elif first is not None:
                # Physical row zero is the header. Consecutive row spans can share a request.
                spans.setdefault((first, col), []).append((row + 1, [_write_cell(v) for v in new[first:col]]))
                first = None
        if row >= len(after):
            continue
        for col, style in enumerate(formats_by_column):
            if not style:
                continue
            changed_quantity = col in quantity_columns and new[col] is not None and new[col] != old[col]
            check_unit = style[0] in ("PERCENT", "TIME") and (
                col >= old_width or row >= old_count or old[col] != new[col])
            if row < old_count and not changed_quantity and not check_unit:
                continue
            if col in quantity_columns and new[col] is not None and not new[col].is_integer():
                style = ("NUMBER", "#,##0.0##")
            existing = cells[row][col] if row < len(cells) else {}
            fmt = (existing.get("userEnteredFormat", {}).get("numberFormat")
                   or existing.get("effectiveFormat", {}).get("numberFormat") or {})
            update_precision = (changed_quantity and fmt.get("type") == "NUMBER"
                                and fmt.get("pattern") in QUANTITY_PATTERNS and fmt["pattern"] != style[1])
            # A generic numeric style would display 5% as 0.05. Keep custom
            # percentage precision, but always use elapsed time for durations.
            update_unit = check_unit and (fmt.get("type") != style[0] or
                                          (style[0] == "TIME" and fmt.get("pattern") != style[1]))
            if not fmt or update_precision or update_unit:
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

    def sync(self, rows, semi_rows=None):
        """Keep single-tab callers compatible. The publisher always supplies both lists."""
        desired = _report_rows(rows)
        split = semi_rows is not None
        if split:
            if self.sheet_id == SEMI_SHEET_ID or any(row[10] != KIND_LABELS["finished"] for row in desired):
                raise ValueError("Invalid finished report destination or rows.")
            semi = _semi_rows(semi_rows)
        with _session(self.credentials) as session:
            fields = ("sheets(properties(sheetId,sheetType,gridProperties(rowCount,columnCount)),"
                      "merges(startColumnIndex,endColumnIndex),"
                      "developerMetadata(metadataId,metadataKey,metadataValue,location,visibility))")
            info = _request(session, "GET", self.url, params={"fields": fields})
            sheet, marker = _report_tab(info, self.sheet_id, METADATA_KEY)
            requests = []
            # Validate both destinations before changing either. The initial move
            # of legacy rows, any subsequent edits, and both checkpoints commit
            # together, including when a response is lost and the worker retries.
            if split:
                semi_sheet, semi_marker = _report_tab(info, SEMI_SHEET_ID, SEMI_METADATA_KEY)
                if (not semi_marker and not desired and not semi and marker
                        and marker.get("metadataValue") != _checkpoint([])):
                    raise SheetSyncError("Cannot split a populated report from an empty database snapshot.")
                requests.extend(self._plan(session, semi_sheet, semi_marker, semi, split=True, semi=True))
            requests.extend(self._plan(session, sheet, marker, desired, split=split))
            if not requests:
                return False
            _request(session, "POST", self.url + ":batchUpdate", json={"requests": requests})
            return True

    def _grid_rows(self, session, sheet_id, start_col, end_col, end_row, cell_fields):
        data = _request(session, "POST", self.url + ":getByDataFilter",
            params={"fields": f"sheets(properties(sheetId),data(startRow,startColumn,rowData(values({cell_fields}))))"},
            json={"dataFilters": [{"gridRange": {"sheetId": sheet_id, "startRowIndex": 0, "endRowIndex": end_row,
                   "startColumnIndex": start_col, "endColumnIndex": end_col}}], "includeGridData": True})
        tabs = data.get("sheets", [])
        blocks = tabs[0].get("data", []) if len(tabs) == 1 and tabs[0].get("properties", {}).get("sheetId") == sheet_id else []
        if len(blocks) != 1 or blocks[0].get("startRow", 0) != 0 or blocks[0].get("startColumn", 0) != start_col:
            raise SheetSyncError("Unexpected report grid response.")
        return [row.get("values", []) for row in blocks[0].get("rowData", [])]

    def _plan(self, session, sheet, marker, desired, *, split, semi=False):
        labels = SEMI_HEADERS if semi else DAILY_HEADERS
        width = len(labels)
        versions = SEMI_WIDTHS if semi else REPORT_WIDTHS
        key = SEMI_METADATA_KEY if semi else METADATA_KEY
        sheet_id = sheet["properties"]["sheetId"]
        grid = sheet["properties"]["gridProperties"]
        old_count = 0
        version = 1 if semi else VERSION
        if marker:
            try:
                state = json.loads(marker["metadataValue"])
                old_count = state["rows"]
                version = state.get("version", 1)
                if type(version) is not int or version not in versions:
                    raise ValueError
                if type(old_count) is not int or not 0 <= old_count < grid["rowCount"]:
                    raise ValueError
            except (KeyError, ValueError, TypeError):
                raise SheetSyncError("Invalid report ownership metadata.") from None

        target_version = VERSION
        if semi:
            # Deploy safely on existing 18-column tabs. A deliberate reduction to
            # A:M upgrades the marker once. Added user columns then stay unowned.
            target_version = 2 if version == 2 or grid["columnCount"] == SEMI_WIDTHS[2] else 1
            if target_version == 2:
                width = SEMI_WIDTHS[2]
                if any(any(v is not None for v in row[width:]) for row in desired):
                    raise SheetSyncError("Legacy quantities cannot be published to the compact report.")
                labels = labels[:width]
                desired = [row[:width] for row in desired]
        old_width = min(width, versions[version])
        if grid["columnCount"] < old_width or grid["rowCount"] < 1:
            raise SheetSyncError("Report header range is incomplete.")
        limit = min(grid["rowCount"], max(old_count, len(desired)) + 1)
        actual_width = min(grid["columnCount"], width)
        if split and any(area.get("startColumnIndex", 0) < actual_width for area in sheet.get("merges", [])):
            raise SheetSyncError("Merged cells found in the report range.")
        if actual_width > old_width:
            # Older versions never owned these columns. Check every existing
            # row of J:L (v1) or K:L (v2), including cells below today's runs.
            if any(area.get("startColumnIndex", 0) < actual_width and
                   area.get("endColumnIndex", grid["columnCount"]) > old_width
                   for area in sheet.get("merges", [])):
                raise SheetSyncError("Cannot take ownership of merged report columns.")
            protection = "userEnteredValue,effectiveValue,note,dataValidation,pivotTable,dataSourceTable,dataSourceFormula"
            columns = self._grid_rows(session, sheet_id, old_width, actual_width, grid["rowCount"], protection)
            if any(any(row) for row in columns):
                raise SheetSyncError("Existing content in the new report columns.")
        fields = "userEnteredValue,effectiveValue,userEnteredFormat(numberFormat),effectiveFormat(numberFormat)"
        if split:
            fields += ",note,dataValidation,pivotTable,dataSourceTable,dataSourceFormula"
            if not marker:
                limit = grid["rowCount"]
        values = self._grid_rows(session, sheet_id, 0, actual_width, limit, fields)
        if split and any(cell.keys() & {"note", "dataValidation", "pivotTable", "dataSourceTable", "dataSourceFormula"}
                         for row in values[old_count + 1:] for cell in row):
            raise SheetSyncError("Protected content in unowned report cells.")
        cells = [(row + [{}] * width)[:width] for row in values]
        expected_headers = labels[:old_width] + (None,) * (width - old_width)
        headers = tuple(_cell_value(c) for c in cells[0]) if cells else ()
        loss_first = not semi and old_width == width and headers == _loss_first(DAILY_HEADERS)
        if not loss_first and headers != expected_headers:
            raise SheetSyncError("Report header does not match the configured columns.")
        cells = cells[1:]
        sheet_rows = [tuple(_cell_value(c) for c in row) for row in cells]
        before = [_report_order(row) for row in sheet_rows] if loss_first else sheet_rows
        new_stamp = _checkpoint(desired, version=target_version)
        if marker:
            owned = before[:old_count]
            # A v1 checksum covers all 18 cells. Only blank N:R may disappear.
            padding = (None,) * (versions[version] - old_width)
            prior_stamp = _checkpoint((row[:old_width] + padding for row in owned), version=version)
            if (len(before) < old_count or prior_stamp != marker["metadataValue"]
                    or any(any(v is not None for v in row) for row in before[old_count:])):
                raise SheetSyncError("Manual changes found in the report range.")
            if prior_stamp == new_stamp:
                return []
        else:
            filled = [row for row in before if any(value is not None for value in row)]
            if filled and (before[:len(filled)] != filled or _checkpoint(filled, version=target_version) != new_stamp):
                raise SheetSyncError("Existing report cells do not match the initial snapshot.")
            old_count = len(filled)

        # Keep user sorting during a pure column extension. Match complete old
        # rows, including repeated runs, without reordering A:J or their notes.
        after = desired
        if marker and semi and version != target_version and Counter(owned) == Counter(desired):
            after = owned
        elif (marker and old_width < width and len(desired) == old_count
                and _checkpoint((row[:old_width] for row in desired), version=version) == prior_stamp):
            by_prefix = {}
            for row in reversed(desired):
                by_prefix.setdefault(row[:old_width], []).append(row)
            after = [by_prefix[row[:old_width]].pop() for row in owned]
        elif not marker and old_count:
            after = before[:old_count]
        elif split and not semi and old_width == width and len(desired) < old_count:
            # Removing the old semi-finished rows need not reset the sort
            # order of the remaining records, including repeated rows.
            retained = [row for row in owned if row[10] == KIND_LABELS["finished"]]
            if Counter(retained) == Counter(desired):
                after = retained
        elif marker and old_width == width and len(desired) >= old_count >= 2:
            # Appending a run or finishing the last one must not reorder
            # untouched rows beneath user notes. Only retain a prefix that
            # matches in full, including repeated rows. Never infer run IDs.
            prefix = old_count if len(desired) > old_count else old_count - 1
            if (owned[:prefix] != desired[:prefix]
                    and Counter(owned[:prefix]) == Counter(desired[:prefix])):
                after = owned[:prefix] + desired[prefix:]
        requests = []
        if old_width < width:
            if actual_width < width:
                requests.append({"appendDimension": {"sheetId": sheet_id, "dimension": "COLUMNS",
                                                     "length": width - actual_width}})
            header = {"sheetId": sheet_id, "startRowIndex": 0, "endRowIndex": 1}
            requests.append({"copyPaste": {
                "source": dict(header, startColumnIndex=old_width - 1, endColumnIndex=old_width),
                "destination": dict(header, startColumnIndex=old_width, endColumnIndex=width),
                "pasteType": "PASTE_FORMAT"}})
            requests.append({"updateCells": {"start": {"sheetId": sheet_id, "rowIndex": 0, "columnIndex": old_width},
                "rows": [{"values": [_write_cell(label) for label in labels[old_width:]]}],
                "fields": "userEnteredValue"}})
        extra = len(after) + 1 - grid["rowCount"]
        if extra > 0:
            requests.append({"appendDimension": {"sheetId": sheet_id, "dimension": "ROWS", "length": extra}})
        # Diff and format in physical sheet order, preserving notes and sorted rows.
        if loss_first:
            after = [_loss_first(row) for row in after]
        formats = SEMI_FORMATS[:width] if semi else (_loss_first(FORMATS) if loss_first else FORMATS)
        quantities = (4, 5, 6, 13, 14, 15) if semi else (5, 6, 7)
        requests.extend(_changes(sheet_id, sheet_rows, after, cells, old_count, old_width, formats, quantities))
        if not marker and (after or split):
            requests.append({"createDeveloperMetadata": {"developerMetadata": {
                "metadataKey": key, "metadataValue": new_stamp, "visibility": "DOCUMENT",
                "location": {"sheetId": sheet_id}}}})
        elif marker and new_stamp != marker["metadataValue"]:
            requests.append({"updateDeveloperMetadata": {
                "dataFilters": [{"developerMetadataLookup": {"metadataId": marker["metadataId"]}}],
                "developerMetadata": {"metadataValue": new_stamp}, "fields": "metadataValue"}})
        return requests
