"""Mock the Sheets REST grid. Never load a real private key or contact Google."""
from copy import deepcopy
from datetime import date
from decimal import Decimal
import hashlib
import json
from unittest.mock import Mock

import pytest
from google.auth.transport.requests import AuthorizedSession
from google.auth.credentials import AnonymousCredentials
from google.oauth2.service_account import Credentials

import production_sheet_client as sheets


DAY = date(2026, 12, 14)
FIRST = (DAY, '=A1&" text"', 1, 0, 3, Decimal("11.125"), Decimal("10.5"), Decimal("0.75"),
         Decimal(1)/14, Decimal(90001)/86400, "半成品", Decimal("0.025"))
SECOND = (DAY, "香蕉", 0, 1, 2, 12, None, None, None, None, "半成品", None)
THIRD = (DAY, "青蔥", 1, 0, 5, 20, 20, 0, 0, 0, "製成品", None)
MATERIAL = (DAY, "桑葚", 1, 0, 25, Decimal("0.125"), Decimal("24.875"), Decimal("0.995"),
            "桑葚汁", 44, "瓶", 4, Decimal(".25"), *(None,) * 5)
OPEN = (DAY, "豬柳條", 0, 1, 20, 0, 20, 1, *(None,) * 10)


def legacy_semi(row):
    return (*row[:4], *(None,) * 7, row[4], row[9], *row[5:9], row[11])


def value(v):
    return {"userEnteredValue": {"stringValue" if isinstance(v, str) else "numberValue": v}}


class GridSession:
    def __init__(self, sheet_id=0, headers=sheets.DAILY_HEADERS):
        self.grid = [[value(title) for title in headers] + [value("公司備註")]]
        self.width = len(headers)
        self.sheet = {"properties": {"sheetId": sheet_id, "title": "改過的名稱", "sheetType": "GRID",
                     "gridProperties": {"rowCount": 1, "columnCount": self.width + 1}}, "developerMetadata": []}
        self.tabs = {sheet_id: self}
        self.batches = []
        self.fail_after_write = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def append(self, n):
        self.grid.extend([[{} for _ in self.grid[0]] for _ in range(n)])
        self.sheet["properties"]["gridProperties"]["rowCount"] += n

    def request(self, method, url, **kwargs):
        assert kwargs["timeout"] == (4, 10) and kwargs["allow_redirects"] is False
        assert url.startswith("https://sheets.googleapis.com/v4/spreadsheets/test-sheet")
        fields = kwargs.get("params", {}).get("fields", "")
        assert fields.count("(") == fields.count(")")
        if method == "GET":
            data = {"sheets": [{"properties": {"sheetId": 42}}, *(deepcopy(tab.sheet) for tab in self.tabs.values())]}
        elif url.endswith(":getByDataFilter"):
            area, = kwargs["json"]["dataFilters"]
            area = area["gridRange"]
            first, last = area["startColumnIndex"], area["endColumnIndex"]
            tab = self.tabs[area["sheetId"]]
            assert 0 <= first < last <= min(tab.width, len(tab.grid[0]))
            rows = [[{key: deepcopy(v) for key, v in cell.items() if key in fields}
                     for cell in row[first:last]] for row in tab.grid[:area["endRowIndex"]]]
            data = {"sheets": [{"properties": {"sheetId": area["sheetId"]}, "data": [{"startColumn": first, "rowData":
                    [{"values": row} for row in rows]}]}]}
        else:
            assert url.endswith(":batchUpdate") and method == "POST"
            changes = kwargs["json"]["requests"]
            self.batches.append(deepcopy(changes))
            for change in changes:
                op, payload = next(iter(change.items()))
                if op == "appendDimension":
                    if payload["dimension"] == "ROWS":
                        self.tabs[payload["sheetId"]].append(payload["length"])
                    else:
                        assert payload["sheetId"] == 0
                        assert payload["dimension"] == "COLUMNS" and payload["length"] == 12 - len(self.grid[0])
                        for row in self.grid:
                            row.extend({} for _ in range(payload["length"]))
                        self.sheet["properties"]["gridProperties"]["columnCount"] += payload["length"]
                elif op == "copyPaste":
                    assert payload["pasteType"] == "PASTE_FORMAT"
                    first = payload["destination"]["startColumnIndex"]
                    assert first in (9, 10)
                    header = {"sheetId": 0, "startRowIndex": 0, "endRowIndex": 1}
                    assert payload["source"] == dict(header, startColumnIndex=first-1, endColumnIndex=first)
                    assert payload["destination"] == dict(header, startColumnIndex=first, endColumnIndex=12)
                    if "userEnteredFormat" in self.grid[0][first-1]:
                        for cell in self.grid[0][first:12]:
                            cell["userEnteredFormat"] = deepcopy(self.grid[0][first-1]["userEnteredFormat"])
                elif op == "updateCells":
                    assert payload["fields"] == "userEnteredValue"
                    start = payload["start"]
                    tab = self.tabs[start["sheetId"]]
                    assert start["rowIndex"] >= 1 or (start["sheetId"] == 0 and start["columnIndex"] in (9, 10))
                    for r, row in enumerate(payload["rows"], start["rowIndex"]):
                        for c, entry in enumerate(row["values"], start["columnIndex"]):
                            assert c < tab.width
                            tab.grid[r][c].pop("userEnteredValue", None)
                            tab.grid[r][c].update(entry)
                elif op == "repeatCell":
                    assert payload["fields"] == "userEnteredFormat.numberFormat"
                    area = payload["range"]
                    tab = self.tabs[area["sheetId"]]
                    assert area["endColumnIndex"] <= tab.width
                    for r in range(area["startRowIndex"], area["endRowIndex"]):
                        for c in range(area["startColumnIndex"], area["endColumnIndex"]):
                            tab.grid[r][c].setdefault("userEnteredFormat", {}).update(payload["cell"]["userEnteredFormat"])
                elif op == "createDeveloperMetadata":
                    marker = deepcopy(payload["developerMetadata"])
                    marker["location"]["locationType"] = "SHEET"
                    sheet_id = marker["location"]["sheetId"]
                    self.tabs[sheet_id].sheet["developerMetadata"].append(dict(marker, metadataId=20 + sheet_id))
                else:
                    assert op == "updateDeveloperMetadata" and payload["fields"] == "metadataValue"
                    entry, = payload["dataFilters"]
                    sheet_id = entry["developerMetadataLookup"]["metadataId"] - 20
                    self.tabs[sheet_id].sheet["developerMetadata"][0].update(payload["developerMetadata"])
            if self.fail_after_write:
                self.fail_after_write = False
                raise TimeoutError("sensitive test response")
            data = {}
        return Mock(status_code=200, json=Mock(return_value=data))


@pytest.fixture
def target(monkeypatch):
    api = GridSession()
    monkeypatch.setattr(sheets, "_credentials", lambda _info: object())
    monkeypatch.setattr(sheets, "_session", lambda _credentials: api)
    return sheets.ProductionSheetClient({}, "test-sheet"), api


def test_header_grid_grows_one_atomic_batch_with_native_values_and_no_replay(target):
    client, api = target
    assert not client.sync([])
    assert client.sync([FIRST, SECOND])
    assert len(api.batches) == 1
    assert [*api.batches[0][0]] == ["appendDimension"]
    assert api.grid[1][0]["userEnteredValue"] == {"numberValue": (DAY-date(1899, 12, 30)).days}
    assert api.grid[1][0]["userEnteredFormat"]["numberFormat"]["type"] == "DATE"
    assert api.grid[1][1] == value(FIRST[1])
    assert api.grid[1][5]["userEnteredValue"] == {"numberValue": 11.125}
    assert api.grid[1][8]["userEnteredFormat"]["numberFormat"]["pattern"] == "0.00%"
    assert "userEnteredValue" not in api.grid[2][8]
    assert round(api.grid[1][9]["userEnteredValue"]["numberValue"] * 86400) == 90001
    assert api.grid[1][9]["userEnteredFormat"]["numberFormat"] == {"type": "TIME", "pattern": "[h]:mm:ss"}
    assert "userEnteredValue" not in api.grid[2][9]
    assert api.grid[1][10] == value("半成品")
    assert api.grid[1][11]["userEnteredValue"] == {"numberValue": .025}
    assert api.grid[1][11]["userEnteredFormat"]["numberFormat"] == {"type": "PERCENT", "pattern": "0.00%"}
    assert "userEnteredValue" not in api.grid[2][11]
    stamp = sheets.checkpoint_for_rows([FIRST, SECOND])
    assert json.loads(stamp)["version"] == 3
    assert api.sheet["developerMetadata"][0]["metadataValue"] == stamp
    assert not client.sync([FIRST, SECOND]) and len(api.batches) == 1


@pytest.fixture
def moved_loss(target):
    client, api = target
    assert client.sync([FIRST, SECOND])
    api.grid[0][11]["note"] = "Tỷ lệ hao hụt"
    api.grid[1][12] = value("人工備註")
    # Native Sheets moveDimension relocates the entire column, leaving the v3 marker intact.
    for row in api.grid:
        row.insert(9, row.pop(11))
    return client, api


def test_loss_after_defect_rate_keeps_checkpoint_and_writes_native_columns(moved_loss):
    client, api = moved_loss
    assert [c["userEnteredValue"]["stringValue"] for c in api.grid[0][8:12]] == ["不良率", "損耗率", "工時", "種類"]
    assert not client.sync([FIRST, SECOND]) and len(api.batches) == 1
    zero = (*FIRST[:-1], 0)
    assert client.sync([zero, SECOND])
    update, = [op["updateCells"] for op in api.batches[-1] if "updateCells" in op]
    assert update["start"] == {"sheetId": 0, "rowIndex": 1, "columnIndex": 9}
    assert update["rows"] == [{"values": [value(0)]}]
    assert api.grid[1][9]["userEnteredValue"] == {"numberValue": 0}
    assert "userEnteredValue" not in api.grid[2][9]

    rows = [zero, SECOND, FIRST, THIRD]
    assert client.sync(rows)
    defect, loss, duration, kind = api.grid[3][8:12]
    assert defect["userEnteredValue"]["numberValue"] == pytest.approx(1 / 14)
    assert loss["userEnteredValue"] == {"numberValue": .025}
    assert loss["userEnteredFormat"]["numberFormat"] == {"type": "PERCENT", "pattern": "0.00%"}
    assert round(duration["userEnteredValue"]["numberValue"] * 86400) == 90001
    assert duration["userEnteredFormat"]["numberFormat"] == {"type": "TIME", "pattern": "[h]:mm:ss"}
    assert kind == value("半成品")
    assert "userEnteredValue" not in api.grid[4][9] and api.grid[4][11] == value("製成品")
    assert api.grid[0][9]["note"] == "Tỷ lệ hao hụt" and api.grid[1][12] == value("人工備註")
    assert api.sheet["developerMetadata"][0]["metadataValue"] == sheets.checkpoint_for_rows(rows)
    api.grid[1], api.grid[3] = api.grid[3], api.grid[1]
    assert not client.sync(rows)


def test_finish_after_moving_loss_restores_percent_and_duration_in_correct_columns(moved_loss):
    client, api = moved_loss
    # A previously empty row may have inherited a generic numeric style.
    for cell in api.grid[2][9:11]:
        cell["userEnteredFormat"]["numberFormat"] = {"type": "NUMBER", "pattern": "0.00"}
    complete = (*SECOND[:2], 1, 0, 2, 12, 12, 0, 0, Decimal("0.125"), "半成品", Decimal("0.05"))
    assert client.sync([FIRST, complete])
    loss, duration, kind = api.grid[2][9:12]
    assert loss["userEnteredValue"] == {"numberValue": .05}
    assert loss["userEnteredFormat"]["numberFormat"] == {"type": "PERCENT", "pattern": "0.00%"}
    assert duration["userEnteredValue"] == {"numberValue": .125}
    assert duration["userEnteredFormat"]["numberFormat"] == {"type": "TIME", "pattern": "[h]:mm:ss"}
    assert kind == value("半成品") and not client.sync([FIRST, complete])


@pytest.mark.parametrize("move", [False, True])
def test_append_and_finish_keep_sorted_rows_with_duplicates_and_notes(target, move):
    client, api = target
    rows = [FIRST, THIRD, FIRST]
    assert client.sync(rows)
    if move:
        for row in api.grid:
            row.insert(9, row.pop(11))
    api.grid[1], api.grid[2] = api.grid[2], api.grid[1]
    api.grid[1][1]["note"] = "青蔥備註"
    api.grid[2][12] = value("第一筆的備註")
    original = deepcopy(api.grid)
    assert client.sync([*rows, SECOND])
    assert api.grid[:4] == original
    assert api.grid[4][1] == value("香蕉")
    complete = (*SECOND[:2], 1, 0, 2, 12, 12, 0, 0, Decimal(".125"), "半成品", 0)
    assert client.sync([*rows, complete])
    assert api.grid[:4] == original
    assert api.grid[4][9 if move else 11]["userEnteredValue"] == {"numberValue": 0}
    assert not client.sync([*rows, complete])
    # A changed duplicate count must never be mistaken for an unchanged sorted prefix.
    changed = [FIRST, THIRD, THIRD, complete, SECOND]
    assert client.sync(changed)
    assert [r[1]["userEnteredValue"]["stringValue"] for r in api.grid[1:]] == [row[1] for row in changed]
    assert not client.sync(changed)


@pytest.mark.parametrize("move", [False, True])
def test_defect_percentage_keeps_units_when_finishing_on_preformatted_rows(target, move):
    client, api = target
    assert client.sync([SECOND, SECOND])
    if move:
        for row in api.grid:
            row.insert(9, row.pop(11))
    api.grid[1][8]["userEnteredFormat"]["numberFormat"] = {"type": "NUMBER", "pattern": "0.00"}
    custom = {"type": "PERCENT", "pattern": "0.000%"}
    api.grid[2][8]["userEnteredFormat"]["numberFormat"] = deepcopy(custom)
    complete = (*SECOND[:2], 1, 0, 2, 12, 20, 1, .05, .125, "半成品", 0)
    assert client.sync([complete, complete])
    assert api.grid[1][8]["userEnteredValue"] == {"numberValue": .05}
    assert api.grid[1][8]["userEnteredFormat"]["numberFormat"] == {"type": "PERCENT", "pattern": "0.00%"}
    assert api.grid[2][8]["userEnteredFormat"]["numberFormat"] == custom
    assert not client.sync([complete, complete])


@pytest.mark.parametrize("issue", ["partial_move", "unexpected_order", "loss", "duration", "kind"])
def test_moved_loss_rejects_misaligned_rows_and_manual_edits(moved_loss, issue):
    client, api = moved_loss
    if issue == "partial_move":
        api.grid[1].insert(11, api.grid[1].pop(9))
    elif issue == "unexpected_order":
        for row in api.grid:
            row[9], row[10] = row[10], row[9]
    else:
        col, manual = {"loss": (9, .5), "duration": (10, .5), "kind": (11, "製成品")}[issue]
        api.grid[1][col] = value(manual)
    with pytest.raises(sheets.SheetSyncError):
        client.sync([FIRST, SECOND, THIRD])
    assert len(api.batches) == 1


def test_user_sort_edits_only_one_cell_preserves_formats_and_trims_old_tail(target):
    client, api = target
    assert client.sync([FIRST, SECOND, THIRD])
    api.grid[1], api.grid[3] = api.grid[3], api.grid[1]
    assert not client.sync([FIRST, SECOND, THIRD])
    api.grid[3][5]["userEnteredFormat"]["backgroundColor"] = {"red": .7}
    api.grid[3][12] = value("人工備註")
    changed = (*FIRST[:5], Decimal("15.375"), *FIRST[6:])
    assert client.sync([THIRD, SECOND, changed])
    updates = [op["updateCells"] for op in api.batches[-1] if "updateCells" in op]
    assert len(updates) == 1 and updates[0]["start"] == {"sheetId": 0, "rowIndex": 3, "columnIndex": 5}
    assert updates[0]["rows"] == [{"values": [value(15.375)]}]
    assert client.sync([SECOND, THIRD])
    assert all("userEnteredValue" not in c for c in api.grid[3][:12])
    assert api.grid[3][5]["userEnteredFormat"]["backgroundColor"] == {"red": .7}
    assert api.grid[3][12] == value("人工備註") and not client.sync([THIRD, SECOND])
    assert client.sync([]) and not client.sync([])


@pytest.mark.parametrize("edit", ["header", "quantity", "literal", "formula", "spill", "new_row", "metadata"])
def test_manual_data_and_formulas_fail_closed_without_any_write(target, edit):
    client, api = target
    assert client.sync([FIRST, SECOND])
    if edit == "new_row":
        api.append(1)
        api.grid[3][1] = value("人工輸入")
    elif edit == "metadata":
        api.sheet["developerMetadata"].append(deepcopy(api.sheet["developerMetadata"][0]))
    elif edit == "header":
        api.grid[0][2] = value("手動標題")
    else:
        api.grid[1][3] = {"quantity": value(99), "literal": value("錯位"),
                          "formula": {"userEnteredValue": {"formulaValue": "=1+2"}, "effectiveValue": {"numberValue": 3}},
                          "spill": {"effectiveValue": {"numberValue": 3}}}[edit]
    with pytest.raises(sheets.SheetSyncError):
        client.sync([FIRST, SECOND, THIRD])
    assert len(api.batches) == 1


def test_initial_snapshot_must_match_existing_data_and_preserves_other_work(target):
    client, api = target
    api.append(3)
    api.grid[3][0] = value("受管範圍外")
    api.grid[1][0] = {"userEnteredFormat": {"numberFormat": {"type": "DATE", "pattern": "m/d/yyyy"}}}
    api.grid[1][2] = value("手動筆記")
    with pytest.raises(sheets.SheetSyncError):
        client.sync([FIRST])
    assert not api.batches
    api.grid[1][2] = {}
    assert client.sync([FIRST])
    assert api.grid[1][0]["userEnteredFormat"]["numberFormat"]["pattern"] == "m/d/yyyy"
    api.sheet["developerMetadata"].clear()
    assert client.sync([FIRST])
    assert list(api.batches[-1][0]) == ["createDeveloperMetadata"] and len(api.batches[-1]) == 1
    assert not client.sync([FIRST]) and api.grid[3][0] == value("受管範圍外")


def test_commit_then_connection_loss_is_safe_to_retry(target):
    client, api = target
    api.fail_after_write = True
    with pytest.raises(sheets.SheetSyncError, match="request failed") as error:
        client.sync([FIRST, SECOND])
    assert "sensitive" not in str(error.value)
    assert not client.sync([FIRST, SECOND]) and len(api.batches) == 1


def legacy_grid(api, *, columns=13, version=1):
    width = 9 if version == 1 else 10
    for col in range(width, 12):
        api.grid[0][col] = {}
    api.grid[0] = api.grid[0][:columns]
    api.sheet["properties"]["gridProperties"]["columnCount"] = columns
    api.grid[0][width-1]["userEnteredFormat"] = {"backgroundColor": {"red": .3}}
    api.append(7)
    # Produce the exact document metadata representation accepted by the live
    # prior publishers, independently of the client's new checkpoint helper.
    original = [float((DAY-date(1899, 12, 30)).days), "青蔥", 2., 0., 10., 40., 40., 0., 0.]
    if version == 2:
        original = [original[0], "青蔥", 1., 0., 5., 20., 20., 0., 0., 0.]
    api.grid[1][:width] = [value(item) for item in original]
    blob = json.dumps(original, ensure_ascii=False, separators=(",", ":")).encode()
    state = {"rows": 1, "sha256": hashlib.sha256(blob).hexdigest()}
    if version == 2:
        state["version"] = 2
    old_stamp = json.dumps(state, separators=(",", ":"))
    api.sheet["developerMetadata"] = [{"metadataKey": sheets.METADATA_KEY, "metadataValue": old_stamp,
        "metadataId": 20, "visibility": "DOCUMENT", "location": {"sheetId": 0, "locationType": "SHEET"}}]


@pytest.mark.parametrize("columns", [9, 10, 11, 13])
def test_migrate_verified_legacy_snapshot_and_keep_identical_records(target, columns):
    client, api = target
    legacy_grid(api, columns=columns)
    if columns > 12:
        api.grid[2][12] = value("另一欄公式與備註")
        api.grid[3][9] = {"userEnteredFormat": {"backgroundColor": {"red": .3}}}
    assert client.sync([THIRD, THIRD, SECOND])
    assert len(api.batches) == 1
    assert api.grid[0][9] == {**value("工時"), "userEnteredFormat": api.grid[0][8]["userEnteredFormat"]}
    assert [c.get("userEnteredValue") for c in api.grid[1][:12]] == [c.get("userEnteredValue") for c in api.grid[2][:12]]
    assert [row[1]["userEnteredValue"]["stringValue"] for row in api.grid[1:4]] == ["青蔥", "青蔥", "香蕉"]
    assert all(api.grid[r][9]["userEnteredValue"] == {"numberValue": 0} for r in (1, 2))
    assert all(api.grid[r][9]["userEnteredFormat"]["numberFormat"]["pattern"] == "[h]:mm:ss" for r in (1, 2, 3))
    assert "userEnteredValue" not in api.grid[3][9]
    assert api.sheet["developerMetadata"][0]["metadataValue"] == sheets.checkpoint_for_rows([THIRD, THIRD, SECOND])
    if columns > 12:
        assert api.grid[2][12] == value("另一欄公式與備註")
        assert api.grid[3][9]["userEnteredFormat"]["backgroundColor"] == {"red": .3}
    assert not client.sync([SECOND, THIRD, THIRD])
    assert client.sync([THIRD, SECOND])
    assert all("userEnteredValue" not in cell for cell in api.grid[3][:12])
    assert not client.sync([THIRD, SECOND])


@pytest.mark.parametrize("columns", [10, 11, 12, 13])
def test_v2_upgrade_adds_only_type_and_loss_without_touching_old_duration(target, columns):
    client, api = target
    legacy_grid(api, version=2, columns=columns)
    api.grid[1][9].update({"note": "舊計時", "userEnteredFormat": {"numberFormat": {"type": "TIME", "pattern": "[h]:mm"}}})
    if columns == 13:
        api.grid[1][12] = {"userEnteredValue": {"formulaValue": "=1+1"}}
    before = deepcopy(api.grid)
    api.fail_after_write = True
    with pytest.raises(sheets.SheetSyncError, match="request failed"):
        client.sync([THIRD])
    assert not client.sync([THIRD])
    assert len(api.batches) == 1
    for old, new in zip(before, api.grid, strict=True):
        assert new[:10] == old[:10] and new[12:] == old[12:]
    for col, title in enumerate(("種類", "損耗率"), start=10):
        assert api.grid[0][col] == {**value(title), "userEnteredFormat": before[0][9]["userEnteredFormat"]}
    assert api.grid[1][10] == value("製成品") and "userEnteredValue" not in api.grid[1][11]
    assert api.grid[1][11]["userEnteredFormat"]["numberFormat"] == {"type": "PERCENT", "pattern": "0.00%"}
    marker, = api.sheet["developerMetadata"]
    assert marker["metadataId"] == 20 and marker["metadataValue"] == sheets.checkpoint_for_rows([THIRD])


def test_v2_upgrade_keeps_user_sort_and_different_loss_values_for_identical_old_rows(target):
    client, api = target
    legacy_grid(api, version=2)
    zero, full = (*THIRD[:10], "半成品", 0), (*THIRD[:10], "半成品", 1)
    old_rows = [row[:10] for row in sheets._report_rows([SECOND, zero, full])]
    state = sheets._checkpoint(old_rows, version=2)
    api.sheet["developerMetadata"][0]["metadataValue"] = state
    for i, row in enumerate(old_rows, start=1):
        api.grid[i][:10] = [value(v) if v is not None else {} for v in row]
    api.grid[1][1]["note"] = "保留排序"
    before = deepcopy(api.grid)
    assert client.sync([zero, full, SECOND])
    assert [row[:10] for row in api.grid] == [row[:10] for row in before]
    assert [row[11].get("userEnteredValue") for row in api.grid[1:4]] == [None, {"numberValue": 0}, {"numberValue": 1}]
    assert not client.sync([zero, full, SECOND])


def test_blank_and_zero_loss_are_distinct_and_manual_changes_are_protected(target):
    client, api = target
    empty, zero = (*FIRST[:-1], None), (*FIRST[:-1], Decimal("0"))
    assert client.sync([empty, SECOND, THIRD])
    assert all("userEnteredValue" not in row[11] for row in api.grid[1:])
    for record, expected in ((zero, 0), (FIRST, .025), (empty, None)):
        assert client.sync([record, SECOND, THIRD])
        update, = [op for op in api.batches[-1] if "updateCells" in op]
        assert update["updateCells"]["start"] == {"sheetId": 0, "rowIndex": 1, "columnIndex": 11}
        assert api.grid[1][11].get("userEnteredValue", {}).get("numberValue") == expected
    for col, manual in ((10, "製成品"), (11, .045)):
        old = api.grid[1][col]
        api.grid[1][col] = value(manual)
        with pytest.raises(sheets.SheetSyncError, match="Manual changes"):
            client.sync([zero])
        api.grid[1][col] = old
    assert len(api.batches) == 4


@pytest.mark.parametrize("bad", [(*FIRST[:-1], -1), (*FIRST[:-1], 1.1), (*FIRST[:-1], False),
                                  (*THIRD[:-1], 0), (*SECOND[:-1], 0), (*THIRD[:-2], "?", None)])
def test_invalid_type_or_inapplicable_loss_rejected_before_writing(target, bad):
    client, api = target
    with pytest.raises(ValueError):
        client.sync([bad])
    assert not api.batches


@pytest.mark.parametrize("version,col", [(1, 9), (1, 10), (1, 11), (2, 10), (2, 11)])
@pytest.mark.parametrize("occupied", [value("手記"), {"userEnteredValue": {"formulaValue": "=0"}},
        {"effectiveValue": {"numberValue": 0}}, {"note": "保留"}, {"dataValidation": {"strict": True}}])
def test_legacy_upgrade_checks_new_columns_even_far_below_snapshot(target, version, col, occupied):
    client, api = target
    legacy_grid(api, version=version)
    api.grid[7][col] = deepcopy(occupied)
    with pytest.raises(sheets.SheetSyncError, match="new report columns"):
        client.sync([FIRST, FIRST])
    assert not api.batches and api.grid[0][col] == {} and api.grid[7][col] == occupied


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("issue", ["digest", "old_formula", "untrusted", "header", "merge", "future_version"])
def test_legacy_upgrade_requires_ownership_and_intact_old_grid(target, issue, version):
    client, api = target
    legacy_grid(api, version=version)
    if issue == "digest":
        api.grid[1][3] = value(1)
    elif issue == "old_formula":
        api.grid[1][2] = {"userEnteredValue": {"formulaValue": "=1+1"}}
    elif issue == "untrusted":
        api.sheet["developerMetadata"].clear()
    elif issue == "header":
        api.grid[0][9] = value("自訂標題")
    elif issue == "future_version":
        api.sheet["developerMetadata"][0]["metadataValue"] = '{"rows":1,"version":4}'
    else:
        api.sheet["merges"] = [{"startColumnIndex": 9, "endColumnIndex": 11}]
    with pytest.raises(sheets.SheetSyncError):
        client.sync([THIRD, THIRD])
    assert not api.batches


def test_quantity_formats_follow_precision_except_for_user_custom_styles(target):
    client, api = target
    original = (*FIRST[:5], 1000, Decimal("1100.125"), Decimal("5.375"), *FIRST[8:])
    assert client.sync([original])
    assert [cell["userEnteredFormat"]["numberFormat"]["pattern"] for cell in api.grid[1][5:8]] == [
        "#,##0", "#,##0.0##", "#,##0.0##"]
    custom = {"type": "NUMBER", "pattern": "#,##0.000"}
    api.grid[1][7]["userEnteredFormat"]["numberFormat"] = deepcopy(custom)
    changed = (*FIRST[:5], Decimal("12.125"), 1500, 0, *FIRST[8:])
    assert client.sync([changed])
    assert [cell["userEnteredFormat"]["numberFormat"]["pattern"] for cell in api.grid[1][5:8]] == [
        "#,##0.0##", "#,##0", "#,##0.000"]
    assert not client.sync([changed])


def test_real_authorized_transport_constructs_without_network():
    with sheets._session(AnonymousCredentials()) as session:
        assert isinstance(session, AuthorizedSession)


@pytest.fixture
def split_target(moved_loss):
    client, api = moved_loss
    assert client.sync([FIRST, THIRD, SECOND])
    api.batches.clear()
    semi = api.tabs[27081234] = GridSession(27081234, sheets.SEMI_HEADERS)
    semi.grid[0][7]["note"] = "Tỷ lệ nguyên liệu đạt"
    return client, api, semi


def test_atomic_split_keeps_legacy_quantities_out_of_kg_and_uses_two_checkpoints(split_target):
    client, api, semi = split_target
    rows = [legacy_semi(FIRST), legacy_semi(SECOND), MATERIAL, OPEN]
    assert client.sync([THIRD], rows)
    batch, = api.batches
    assert {op["updateCells"]["start"]["sheetId"] for op in batch if "updateCells" in op} == {0, 27081234}
    assert api.grid[1][11] == value("製成品") and api.grid[1][12] == value("人工備註")
    assert all("userEnteredValue" not in cell for row in api.grid[2:] for cell in row[:12])
    assert api.sheet["developerMetadata"][0]["metadataValue"] == sheets.checkpoint_for_rows([THIRD])
    marker, = semi.sheet["developerMetadata"]
    assert marker["metadataKey"] == "patrol_production_semi_v1"
    assert marker["visibility"] == "DOCUMENT" and marker["location"]["sheetId"] == 27081234
    assert json.loads(marker["metadataValue"])["rows"] == 4
    assert semi.grid[0][7]["note"] == "Tỷ lệ nguyên liệu đạt"
    assert all("userEnteredValue" not in c for row in semi.grid[1:3] for c in row[4:11])
    assert semi.grid[1][1] == value(FIRST[1])
    assert semi.grid[1][13]["userEnteredValue"] == {"numberValue": 11.125}
    assert semi.grid[1][17]["userEnteredValue"] == {"numberValue": .025}
    assert semi.grid[1][17]["userEnteredFormat"]["numberFormat"]["type"] == "PERCENT"
    assert all("userEnteredValue" not in c for c in semi.grid[2][14:18])
    assert all("userEnteredValue" not in c for row in semi.grid[3:5] for c in row[13:18])
    assert [cell["userEnteredFormat"]["numberFormat"]["pattern"] for cell in semi.grid[3][4:8]] == [
        "#,##0", "#,##0.0##", "#,##0.0##", "0.00%"]
    assert semi.grid[3][7]["userEnteredValue"] == {"numberValue": .995}
    assert semi.grid[3][8] == value("桑葚汁") and semi.grid[3][10] == value("瓶")
    assert semi.grid[3][9]["userEnteredValue"] == {"numberValue": 44}
    assert semi.grid[3][12]["userEnteredFormat"]["numberFormat"] == {"type": "TIME", "pattern": "[h]:mm:ss"}
    assert semi.grid[4][5]["userEnteredValue"] == {"numberValue": 0}
    assert all("userEnteredValue" not in c for c in semi.grid[4][8:13])
    assert not client.sync([THIRD], rows)


@pytest.mark.parametrize("issue", ["missing", "header", "other_values", "formula", "merge", "validation",
                                   "existing_note", "source_modified", "source_ownership"])
def test_split_refuses_untrusted_tabs_before_touching_either(split_target, issue):
    client, api, semi = split_target
    semi.append(12)
    if issue == "missing":
        del api.tabs[27081234]
    elif issue == "header":
        semi.grid[0][16] = value("不良率")
    elif issue == "other_values":
        semi.grid[12][17] = value("遠處資料")
    elif issue == "formula":
        semi.grid[1][2] = {"userEnteredValue": {"formulaValue": "=1+1"}}
    elif issue == "merge":
        semi.sheet["merges"] = [{"startColumnIndex": 4, "endColumnIndex": 6}]
    elif issue == "validation":
        semi.grid[4][2] = {"dataValidation": {"strict": True}}
    elif issue == "existing_note":
        semi.grid[1][2] = {"note": "人工備註"}
    elif issue == "source_modified":
        api.grid[2][5] = value(58)
    elif issue == "source_ownership":
        api.sheet["developerMetadata"][0]["location"]["sheetId"] = 27081234
    before = deepcopy((api.grid, semi.grid))
    with pytest.raises(sheets.SheetSyncError):
        client.sync([THIRD], [legacy_semi(FIRST), legacy_semi(SECOND)])
    assert not api.batches and (api.grid, semi.grid) == before


def test_split_retry_and_sorted_rows_with_duplicates_then_finish_and_delete(split_target):
    client, api, semi = split_target
    rows = [legacy_semi(FIRST), legacy_semi(SECOND), MATERIAL, MATERIAL]
    api.fail_after_write = True
    with pytest.raises(sheets.SheetSyncError, match="request failed"):
        client.sync([THIRD], rows)
    assert not client.sync([THIRD], rows) and len(api.batches) == 1
    semi.grid[2], semi.grid[3] = semi.grid[3], semi.grid[2]
    semi.grid[2][1]["note"] = "保留排序"
    semi.grid[2][18] = value("使用者額外欄位")
    before = deepcopy(semi.grid)
    assert not client.sync([THIRD], rows)
    assert client.sync([THIRD], [*rows, OPEN])
    completed = (*OPEN[:2], 1, 0, *OPEN[4:8], "=A1", 0, "包", 3, .125, *(None,) * 5)
    assert client.sync([THIRD], [*rows, completed])
    assert semi.grid[:5] == before
    assert semi.grid[5][8] == value("=A1") and semi.grid[5][9]["userEnteredValue"] == {"numberValue": 0}
    assert semi.grid[5][11]["userEnteredValue"] == {"numberValue": 3}
    assert client.sync([THIRD], [])
    assert all("userEnteredValue" not in cell for row in semi.grid[1:] for cell in row[:18])
    assert not client.sync([THIRD], [])


def test_first_split_refuses_empty_snapshot_then_keeps_finished_sort_order(split_target):
    client, api, semi = split_target
    with pytest.raises(sheets.SheetSyncError, match="empty database"):
        client.sync([], [])
    assert not api.batches and len(semi.grid) == 1
    other = (DAY, "草莓", *THIRD[2:])
    assert client.sync([FIRST, THIRD, SECOND, other, THIRD])
    api.grid[1], api.grid[4] = api.grid[4], api.grid[1]
    assert client.sync([THIRD, other, THIRD], [legacy_semi(FIRST), legacy_semi(SECOND)])
    assert [r[1]["userEnteredValue"]["stringValue"] for r in api.grid[1:4]] == ["草莓", "青蔥", "青蔥"]
    assert client.sync([], []) and not client.sync([], [])


@pytest.mark.parametrize("issue", ["manual", "duplicate", "key", "visibility", "stamp"])
def test_semi_ownership_violation_also_blocks_finished_tab_changes(split_target, issue):
    client, api, semi = split_target
    rows = [legacy_semi(FIRST), legacy_semi(SECOND), MATERIAL]
    assert client.sync([THIRD], rows)
    marker, = semi.sheet["developerMetadata"]
    if issue == "manual":
        semi.grid[3][7] = value(.5)
    elif issue == "duplicate":
        semi.sheet["developerMetadata"].append(deepcopy(marker))
    elif issue == "key":
        marker["metadataKey"] = sheets.METADATA_KEY
    elif issue == "visibility":
        marker["visibility"] = "PROJECT"
    else:
        marker["metadataValue"] = '{"rows":3,"sha256":"bogus"}'
    with pytest.raises(sheets.SheetSyncError):
        client.sync([], [*rows, OPEN])
    assert len(api.batches) == 1 and api.grid[1][1] == value(THIRD[1])


def test_split_rejects_mixed_data_and_invalid_yield_before_writing(split_target):
    client, api, semi = split_target
    for finished, rows in (([FIRST], []), ([THIRD], [(*MATERIAL[:7], 99.5, *MATERIAL[8:])]),
                           ([THIRD], [(*MATERIAL[:13], 1, *MATERIAL[14:])]), ([], [(*OPEN[:11], 2, *OPEN[12:])])):
        with pytest.raises(ValueError):
            client.sync(finished, rows)
    assert not api.batches


def trim_semi_tab(tab):
    tab.width = tab.sheet["properties"]["gridProperties"]["columnCount"] = 13
    for row in tab.grid:
        del row[13:]


def test_blank_legacy_columns_can_be_removed_without_rewriting_sorted_materials(split_target):
    client, api, semi = split_target
    rows = [OPEN, MATERIAL, MATERIAL]
    assert client.sync([THIRD], rows)
    marker, = semi.sheet["developerMetadata"]
    assert json.loads(marker["metadataValue"]).get("version", 1) == 1
    semi.grid[1], semi.grid[3] = semi.grid[3], semi.grid[1]
    semi.grid[1][1]["note"] = "排序後保留"
    trim_semi_tab(semi)
    before = deepcopy(semi.grid)
    assert client.sync([THIRD], rows)
    assert [list(op) for op in api.batches[-1]] == [["updateDeveloperMetadata"]]
    assert semi.grid == before
    assert json.loads(marker["metadataValue"])["version"] == 2
    assert not client.sync([THIRD], rows)
    # A later manual N column belongs to the user, even if it has the former title.
    semi.sheet["properties"]["gridProperties"]["columnCount"] += 1
    for row in semi.grid:
        row.append(value("自行記錄"))
    semi.grid[0][13] = value("舊版生產數量")
    assert client.sync([THIRD], [*rows, OPEN])
    assert semi.grid[4][6]["userEnteredValue"]["numberValue"] == 20
    assert semi.grid[4][7]["userEnteredFormat"]["numberFormat"]["type"] == "PERCENT"
    assert client.sync([THIRD], [*rows, MATERIAL])
    assert semi.grid[4][10] == value("瓶")
    assert semi.grid[4][12]["userEnteredFormat"]["numberFormat"]["pattern"] == "[h]:mm:ss"
    assert client.sync([THIRD], [])
    assert semi.grid[1][13] == value("自行記錄") and not client.sync([THIRD], [])


@pytest.mark.parametrize("problem", ["deleted_values", "old_source", "manual_change", "header", "too_short"])
def test_compact_transition_cannot_lose_legacy_data_or_overwrite_manual_changes(split_target, problem):
    client, api, semi = split_target
    rows = [legacy_semi(FIRST)] if problem == "deleted_values" else [MATERIAL]
    assert client.sync([THIRD], rows)
    trim_semi_tab(semi)
    if problem == "manual_change":
        semi.grid[1][6] = value(19)
    elif problem == "header":
        semi.grid[0][12] = value("備註")
    elif problem == "too_short":
        semi.sheet["properties"]["gridProperties"]["columnCount"] = 12
    before = deepcopy((api.grid, semi.grid))
    with pytest.raises(sheets.SheetSyncError):
        client.sync([], [legacy_semi(FIRST)] if problem == "old_source" else [MATERIAL])
    assert (api.grid, semi.grid) == before and len(api.batches) == 1


def test_compact_sheet_multi_output_finish_edit_and_removal(split_target):
    client, api, semi = split_target
    trim_semi_tab(semi)
    extra = (DAY, "桑葚", *(None,) * 6, "桑葚肉", 12, "包", 2, *(None,) * 6)
    assert client.sync([THIRD], [MATERIAL, extra])
    assert all("userEnteredValue" not in c for c in semi.grid[2][2:8] + [semi.grid[2][12]])
    assert [c["userEnteredValue"] for c in semi.grid[2][8:12]] == [
        {"stringValue": "桑葚肉"}, {"numberValue": 12}, {"stringValue": "包"}, {"numberValue": 2}]
    assert not client.sync([THIRD], [MATERIAL, extra])
    assert client.sync([THIRD], [MATERIAL, (*extra[:9], 30, "包", 3, *extra[12:])])
    assert semi.grid[2][9]["userEnteredValue"]["numberValue"] == 30
    assert client.sync([THIRD], [MATERIAL])
    assert all("userEnteredValue" not in c for c in semi.grid[2])
    for invalid in ([extra], [OPEN, extra], [MATERIAL, (*extra[:4], 500, *extra[5:])],
                    [MATERIAL, (*extra[:11], None, *extra[12:])], [MATERIAL, (*extra[:12], .25, *extra[13:])]):
        with pytest.raises(ValueError):
            client.sync([THIRD], invalid)
    assert not client.sync([THIRD], [MATERIAL])


def test_new_compact_tab_supports_empty_first_sync_and_retry(split_target):
    client, api, semi = split_target
    trim_semi_tab(semi)
    assert client.sync([THIRD], [])
    api.fail_after_write = True
    with pytest.raises(sheets.SheetSyncError):
        client.sync([THIRD], [MATERIAL])
    assert not client.sync([THIRD], [MATERIAL])
    assert len(semi.grid[1]) == 13 and semi.grid[1][8] == value("桑葚汁")


def test_only_sheets_scope_and_official_google_endpoint(monkeypatch):
    fake = Mock(return_value=object())
    monkeypatch.setattr(Credentials, "from_service_account_info", fake)
    info = {"type": "service_account", "client_email": "test@example.invalid", "private_key": "dummy",
            "private_key_id": "dummy-id", "project_id": "unused", "token_uri": sheets.TOKEN_URI}
    client = sheets.ProductionSheetClient(info, "test-sheet")
    cfg, = fake.call_args.args
    assert cfg == {key: info[key] for key in ("client_email", "private_key", "private_key_id", "token_uri")}
    assert fake.call_args.kwargs == {"scopes": ["https://www.googleapis.com/auth/spreadsheets"]}
    with pytest.raises(sheets.SheetSyncError):
        sheets.ProductionSheetClient(dict(info, token_uri="https://example.invalid"), "test-sheet")
    assert fake.call_count == 1 and "test-sheet" in client.url
    with pytest.raises(ValueError):
        sheets.ProductionSheetClient(info, "../test-sheet?anything=1")
