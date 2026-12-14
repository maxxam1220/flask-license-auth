"""Mock the Sheets REST grid. Never load a real private key or contact Google."""
from copy import deepcopy
from datetime import date
from decimal import Decimal
from unittest.mock import Mock

import pytest
from google.auth.transport.requests import AuthorizedSession
from google.auth.credentials import AnonymousCredentials
from google.oauth2.service_account import Credentials

import production_sheet_client as sheets


DAY = date(2026, 12, 14)
FIRST = (DAY, '=A1&" text"', 1, 0, 3, Decimal("11.125"), Decimal("10.5"), Decimal("0.75"), Decimal(1)/14)
SECOND = (DAY, "香蕉", 0, 1, 2, 12, None, None, None)
THIRD = (DAY, "青蔥", 2, 0, 5, 20, 20, 0, 0)


def value(v):
    return {"userEnteredValue": {"stringValue" if isinstance(v, str) else "numberValue": v}}


class GridSession:
    def __init__(self):
        self.grid = [[value(title) for title in sheets.DAILY_HEADERS] + [value("公司備註")]]
        self.sheet = {"properties": {"sheetId": 0, "title": "改過的名稱", "sheetType": "GRID",
                     "gridProperties": {"rowCount": 1, "columnCount": 10}}, "developerMetadata": []}
        self.batches = []
        self.fail_after_write = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def append(self, n):
        self.grid.extend([[{} for _ in range(10)] for _ in range(n)])
        self.sheet["properties"]["gridProperties"]["rowCount"] += n

    def request(self, method, url, **kwargs):
        assert kwargs["timeout"] == (4, 10) and kwargs["allow_redirects"] is False
        assert url.startswith("https://sheets.googleapis.com/v4/spreadsheets/test-sheet")
        fields = kwargs.get("params", {}).get("fields", "")
        assert fields.count("(") == fields.count(")")
        if method == "GET":
            data = {"sheets": [{"properties": {"sheetId": 42}}, deepcopy(self.sheet)]}
        elif url.endswith(":getByDataFilter"):
            area, = kwargs["json"]["dataFilters"]
            area = area["gridRange"]
            assert (area["sheetId"], area["startColumnIndex"], area["endColumnIndex"]) == (0, 0, 9)
            data = {"sheets": [{"properties": {"sheetId": 0}, "data": [{"rowData":
                    [{"values": deepcopy(row[:9])} for row in self.grid[:area["endRowIndex"]]]}]}]}
        else:
            assert url.endswith(":batchUpdate") and method == "POST"
            changes = kwargs["json"]["requests"]
            self.batches.append(deepcopy(changes))
            for change in changes:
                op, payload = next(iter(change.items()))
                if op == "appendDimension":
                    assert payload["sheetId"] == 0 and payload["dimension"] == "ROWS"
                    self.append(payload["length"])
                elif op == "updateCells":
                    assert payload["fields"] == "userEnteredValue"
                    start = payload["start"]
                    assert start["sheetId"] == 0 and start["rowIndex"] >= 1
                    for r, row in enumerate(payload["rows"], start["rowIndex"]):
                        for c, entry in enumerate(row["values"], start["columnIndex"]):
                            assert c < 9
                            self.grid[r][c].pop("userEnteredValue", None)
                            self.grid[r][c].update(entry)
                elif op == "repeatCell":
                    assert payload["fields"] == "userEnteredFormat.numberFormat"
                    area = payload["range"]
                    assert area["sheetId"] == 0 and area["endColumnIndex"] <= 9
                    for r in range(area["startRowIndex"], area["endRowIndex"]):
                        for c in range(area["startColumnIndex"], area["endColumnIndex"]):
                            self.grid[r][c].setdefault("userEnteredFormat", {}).update(payload["cell"]["userEnteredFormat"])
                elif op == "createDeveloperMetadata":
                    marker = deepcopy(payload["developerMetadata"])
                    marker["location"]["locationType"] = "SHEET"
                    self.sheet["developerMetadata"].append(dict(marker, metadataId=20))
                else:
                    assert op == "updateDeveloperMetadata" and payload["fields"] == "metadataValue"
                    assert payload["dataFilters"] == [{"developerMetadataLookup": {"metadataId": 20}}]
                    self.sheet["developerMetadata"][0].update(payload["developerMetadata"])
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
    stamp = sheets.checkpoint_for_rows([FIRST, SECOND])
    assert api.sheet["developerMetadata"][0]["metadataValue"] == stamp
    assert not client.sync([FIRST, SECOND]) and len(api.batches) == 1


def test_user_sort_edits_only_one_cell_preserves_formats_and_trims_old_tail(target):
    client, api = target
    assert client.sync([FIRST, SECOND, THIRD])
    api.grid[1], api.grid[3] = api.grid[3], api.grid[1]
    assert not client.sync([FIRST, SECOND, THIRD])
    api.grid[3][5]["userEnteredFormat"]["backgroundColor"] = {"red": .7}
    api.grid[3][9] = value("人工備註")
    changed = (*FIRST[:5], Decimal("15.375"), *FIRST[6:])
    assert client.sync([changed, SECOND, THIRD])
    updates = [op["updateCells"] for op in api.batches[-1] if "updateCells" in op]
    assert len(updates) == 1 and updates[0]["start"] == {"sheetId": 0, "rowIndex": 3, "columnIndex": 5}
    assert updates[0]["rows"] == [{"values": [value(15.375)]}]
    assert client.sync([SECOND, THIRD])
    assert all("userEnteredValue" not in c for c in api.grid[3][:9])
    assert api.grid[3][5]["userEnteredFormat"]["backgroundColor"] == {"red": .7}
    assert api.grid[3][9] == value("人工備註") and not client.sync([THIRD, SECOND])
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


def test_quantity_formats_follow_precision_except_for_user_custom_styles(target):
    client, api = target
    original = (*FIRST[:5], 1000, Decimal("1100.125"), Decimal("5.375"), FIRST[8])
    assert client.sync([original])
    assert [cell["userEnteredFormat"]["numberFormat"]["pattern"] for cell in api.grid[1][5:8]] == [
        "#,##0", "#,##0.0##", "#,##0.0##"]
    custom = {"type": "NUMBER", "pattern": "#,##0.000"}
    api.grid[1][7]["userEnteredFormat"]["numberFormat"] = deepcopy(custom)
    changed = (*FIRST[:5], Decimal("12.125"), 1500, 0, FIRST[8])
    assert client.sync([changed])
    assert [cell["userEnteredFormat"]["numberFormat"]["pattern"] for cell in api.grid[1][5:8]] == [
        "#,##0.0##", "#,##0", "#,##0.000"]
    assert not client.sync([changed])


def test_real_authorized_transport_constructs_without_network():
    with sheets._session(AnonymousCredentials()) as session:
        assert isinstance(session, AuthorizedSession)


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
