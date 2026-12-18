"""Exercise Drive and Sheets entirely through local fake REST sessions."""
from copy import deepcopy
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import pest_cloud as cloud


class FakeSession:
    def __init__(self):
        self.calls = []
        self.replies = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, deepcopy(kwargs)))
        assert kwargs["allow_redirects"] is False and kwargs["timeout"] == (4, 30)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def response(body=None, *, status=200, content=b""):
    return SimpleNamespace(json=lambda: body, status_code=status, content=content)


@pytest.fixture
def target(monkeypatch):
    session = FakeSession()
    credentials = Mock()
    monkeypatch.setattr(cloud, "_credentials", lambda _info: credentials)
    monkeypatch.setattr(cloud, "_session", lambda _credentials: session)
    client = cloud.PestCloud({}, "test-sheet", "private-folder")
    credentials.with_scopes.assert_called_once_with([cloud.SHEETS_SCOPE, cloud.DRIVE_SCOPE])
    return client, session


def test_preallocate_then_upload_and_retry_uses_same_private_file(target):
    client, session = target
    session.replies.append(response({"ids": ["new-photo", "second"]}))
    assert client.generate_ids(2) == ["new-photo", "second"]
    assert session.calls[0][2]["params"]["count"] == 2
    saved = {"id": "new-photo", "mimeType": "image/jpeg", "size": "3",
             "md5Checksum": "900150983cd24fb0d6963f7d28e17f72",
             "parents": ["private-folder"], "trashed": False}
    session.replies.extend([TimeoutError("private internal response"), response(status=409), response(saved)])
    with pytest.raises(cloud.SheetSyncError, match="^Google request failed"):
        client.upload("new-photo", "現場.jpg", b"abc")
    client.upload("new-photo", "現場.jpg", b"abc")
    assert [call[0] for call in session.calls] == ["GET", "POST", "POST", "GET"]
    for _, url, args in session.calls[1:3]:
        assert url == cloud.UPLOAD_URL
        assert b'"id": "new-photo"' in args["data"] and b'"parents": ["private-folder"]' in args["data"]
        assert "multipart/related" in args["headers"]["Content-Type"]
        assert b"\r\nabc\r\n" in args["data"] and b"permissions" not in args["data"]


@pytest.mark.parametrize("change", [{"id": "wrong"}, {"mimeType": "text/html"}, {"size": "0"},
                                    {"parents": ["other"]}, {"md5Checksum": "wrong"}, {"trashed": True}])
def test_conflict_accepted_only_when_the_requested_private_photo_matches(target, change):
    client, session = target
    saved = {"id": "new-photo", "mimeType": "image/jpeg", "size": "3", "parents": ["private-folder"],
             "md5Checksum": "900150983cd24fb0d6963f7d28e17f72", "trashed": False, **change}
    session.replies.extend([response(status=409), response(saved)])
    with pytest.raises(cloud.SheetSyncError, match="differs"):
        client.upload("new-photo", "photo.jpg", b"abc")
    assert len(session.calls) == 2


@pytest.mark.parametrize("ids", [[], ["a"], ["a", "a"], ["a", "../other"]])
def test_bad_preallocated_ids_are_rejected(target, ids):
    client, session = target
    session.replies.append(response({"ids": ids}))
    with pytest.raises(cloud.SheetSyncError):
        client.generate_ids(2)


def test_download_uses_authenticated_media_without_changing_sharing(target):
    client, session = target
    session.replies.append(response(content=b"image"))
    assert client.download("abc") == b"image"
    method, url, args = session.calls[0]
    assert (method, url, args["params"]) == ("GET", cloud.FILES_URL + "/abc",
                                            {"alt": "media", "supportsAllDrives": "true"})
    with pytest.raises(ValueError):
        client.download("https://example.invalid/photo")


SUBMISSION = "009deb87-7443-4a79-8527-a6c715df806b"


def record(kind="box", photos=("image-1",)):
    return SimpleNamespace(submission_id=SUBMISSION, kind=kind, code="1F-01", location="1F", inspector="=A1",
                           note="=IMPORTXML(A1)", answers=[True, False, True, False],
                           created_at=datetime(2026, 12, 15, 16), photos=[SimpleNamespace(drive_id=v) for v in photos])


def grid(kind, ids=(), *, header_only=False):
    sheet_id, title = cloud.TABS[kind]
    clean, replace = ("清潔", "更換黏蚊紙") if kind == "lamp" else ("盒內清潔", "更換黏鼠板或補充鼠餌")
    headers = ["檢查時間", "設備編號", "位置", "外觀良好", "整體完整", clean, replace,
               "檢查員", "備註", "照片 1", "照片 2", "照片 3", "紀錄識別碼"]
    cell = lambda text: {"userEnteredValue": {"stringValue": text}}
    blocks = [{"rowData": [{"values": [cell("病媒巡檢")]}, {"values": [cell(h) for h in headers]}]}]
    if not header_only:
        blocks.append({"startRow": 2, "startColumn": 12, "rowData": [{"values": [cell(i)]} for i in ids]})
    return {"sheets": [{"properties": {"sheetId": sheet_id, "title": title, "sheetType": "GRID"}, "data": blocks}]}


@pytest.mark.parametrize("kind", ["box", "lamp", "bait"])
def test_append_writes_typed_safe_cells_and_previewable_file_chips_in_one_row(target, kind):
    client, session = target
    session.replies.extend([response(grid(kind, ["a prior row"])), response({})])
    client.append(record(kind, ("first-id", "second-id")))
    assert len(session.calls) == 2
    read, write = [call[2]["json"] for call in session.calls]
    sheet_id = cloud.TABS[kind][0]
    assert read["dataFilters"][1] == {"gridRange": {"sheetId": sheet_id, "startRowIndex": 2,
                                                     "startColumnIndex": 12, "endColumnIndex": 13}}
    assert len(write["requests"]) == 1 and set(write["requests"][0]) == {"appendCells"}
    data = write["requests"][0]["appendCells"]
    assert data["sheetId"] == sheet_id and len(data["rows"]) == 1
    cells = data["rows"][0]["values"]
    assert len(cells) == 13
    assert cells[0]["userEnteredValue"] == {"numberValue": (datetime(2026, 12, 16)-datetime(1899, 12, 30)).days}
    assert cells[0]["userEnteredFormat"]["numberFormat"]["type"] == "DATE_TIME"
    assert [v["userEnteredValue"]["stringValue"] for v in cells[3:7]] == ["是", "否", "是", "否"]
    assert cells[7]["userEnteredValue"] == {"stringValue": "=A1"}
    assert cells[8]["userEnteredValue"] == {"stringValue": "=IMPORTXML(A1)"}
    for col, file_id in [(9, "first-id"), (10, "second-id")]:
        assert cells[col]["userEnteredValue"] == {"stringValue": "@"}
        assert cells[col]["chipRuns"] == [{"startIndex": 0, "chip": {"richLinkProperties": {
            "uri": f"https://drive.google.com/file/d/{file_id}/view"}}}]
    assert cells[11] == {} and cells[12]["userEnteredValue"] == {"stringValue": SUBMISSION}


def test_retry_rechecks_id_after_lost_response_without_touching_manually_edited_row(target):
    client, session = target
    session.replies.extend([response(grid("lamp")), TimeoutError("do not print"),
                            response(grid("lamp", [SUBMISSION]))])
    with pytest.raises(cloud.AmbiguousWriteError, match="outcome unknown"):
        client.append(record("lamp"))
    client.append(record("lamp"))
    assert sum(url.endswith(":batchUpdate") for _, url, _ in session.calls) == 1


def test_chip_fallback_keeps_photo_as_clickable_private_link(target):
    client, session = target
    session.replies.extend([response(grid("box")), response({"error": {"message": "Invalid chipRuns"}}, status=400),
                            response({})])
    client.append(record())
    cells = session.calls[-1][2]["json"]["requests"][0]["appendCells"]["rows"][0]["values"]
    assert cells[9] == {"userEnteredValue": {"stringValue": "照片 1"}, "userEnteredFormat": {
        "textFormat": {"link": {"uri": "https://drive.google.com/file/d/image-1/view"}}}}


@pytest.mark.parametrize("issue", ["title", "gid", "heading", "uuid_column", "duplicates"])
def test_stops_without_writing_over_incompatible_grids(target, issue):
    client, session = target
    body = grid("bait", [SUBMISSION, SUBMISSION] if issue == "duplicates" else [])
    tab = body["sheets"][0]
    if issue == "title":
        tab["properties"]["title"] = "Other"
    if issue == "gid":
        tab["properties"]["sheetId"] = 0
    if issue == "heading":
        tab["data"][0]["rowData"][1]["values"][0] = {"userEnteredValue": {"formulaValue": "=\"檢查時間\""}}
    if issue == "uuid_column":
        tab["data"].pop()
    session.replies.append(response(body))
    with pytest.raises(cloud.SheetSyncError):
        client.append(record("bait"))
    assert len(session.calls) == 1


@pytest.mark.parametrize("status,ambiguous", [(403, False), (408, True), (500, True), (503, True)])
def test_failed_append_does_not_immediately_resend(target, status, ambiguous):
    client, session = target
    session.replies.extend([response(grid("box")), response({"error": {"message": "private details"}}, status=status)])
    with pytest.raises(cloud.SheetSyncError) as err:
        client.append(record())
    assert isinstance(err.value, cloud.AmbiguousWriteError) is ambiguous
    assert "private details" not in str(err.value) and len(session.calls) == 2


def test_verify_access_reads_only_designated_folder_and_two_header_rows(target):
    client, session = target
    folder = {"id": "private-folder", "mimeType": "application/vnd.google-apps.folder", "driveId": cloud.SHARED_DRIVE_ID,
              "trashed": False, "capabilities": {"canAddChildren": True}}
    session.replies.extend([response(folder), *(response(grid(kind, header_only=True)) for kind in cloud.TABS)])
    client.verify_access()
    assert session.calls[0][:2] == ("GET", cloud.FILES_URL + "/private-folder")
    for _, url, args in session.calls[1:]:
        assert url.endswith(":getByDataFilter")
        area, = args["json"]["dataFilters"]
        assert area["gridRange"]["endRowIndex"] == 2
    for bad in [{"driveId": "other"}, {"capabilities": {}}, {"trashed": True}]:
        session.replies.append(response({**folder, **bad}))
        with pytest.raises(cloud.SheetSyncError, match="writable folder"):
            client.verify_access()
