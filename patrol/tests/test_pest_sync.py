"""Exercise the durable outbox independently of Google and production credentials."""
from datetime import timedelta
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy import func, inspect, select

from migrations import LATEST_VERSION, upgrade_schema
from models import SchemaVersion, User, db, utcnow
from pest_cloud import AmbiguousWriteError, PestCloud
from pest_models import PestPhoto, PestRecord
from pest_sync import SYNC_LOCK, _publish_next, load_photo
from production_sheet_client import SheetSyncError
from test_app import application, actors_only
from test_postgres_features import postgres_app


def enqueue(user, *photos):
    row = PestRecord(submission_id=str(uuid4()), kind="box", code="1F-01", location="1F",
                     user_id=user.id, inspector=user.display_name, answers=[True, True, False, False],
                     photos=[PestPhoto(data=image, size_bytes=len(image)) for image in photos])
    db.session.add(row)
    db.session.flush()
    key = row.id
    db.session.commit()
    return key


def test_drive_retry_retains_bytes_then_releases_only_verified_photos(application, actors_only):
    a, b = b"\xff\xd8\xffphone1", b"\xff\xd8\xffphone2"
    cloud = application.extensions["pest_cloud"] = Mock(spec=PestCloud)
    cloud.generate_ids.return_value = ["one", "two"]
    cloud.upload.side_effect = [SheetSyncError("timeout"), None, None]
    key = enqueue(actors_only["inspector"], a, b)
    assert _publish_next(cloud)  # Allocate IDs before the first upload.
    assert _publish_next(cloud)
    assert not _publish_next(cloud)
    record = db.session.get(PestRecord, key)
    assert record.attempts == 1 and record.retry_at > utcnow()
    assert [load_photo(p) for p in record.photos] == [a, b]
    cloud.download.assert_not_called()
    record.retry_at = utcnow() - timedelta(seconds=1)
    db.session.commit()
    assert _publish_next(cloud)
    photos = db.session.scalars(select(PestPhoto).order_by(PestPhoto.id)).all()
    assert [p.data for p in photos] == [None, b]
    db.session.remove()
    assert _publish_next(cloud)
    cloud.append.assert_not_called()
    assert _publish_next(cloud)
    assert not _publish_next(cloud)
    assert [call.args[0] for call in cloud.upload.call_args_list] == ["one", "one", "two"]
    cloud.generate_ids.assert_called_once_with(2)
    cloud.append.assert_called_once()
    record = db.session.get(PestRecord, key)
    assert record.synced_at and not record.retry_at
    photo_id = record.photos[0].id
    cloud.download.return_value = a
    assert load_photo(record.photos[0]) == a
    cloud.download.assert_called_once_with("one")
    cloud.download.return_value = b"invalid"
    with pytest.raises(OSError):
        load_photo(db.session.get(PestPhoto, photo_id))


@pytest.mark.parametrize("interrupted", [False, True])
def test_unconfirmed_append_waits_across_restart_and_other_rows_proceed(application, actors_only, interrupted):
    cloud = Mock(spec=PestCloud)
    first, second = (enqueue(actors_only["inspector"]) for _ in range(2))
    cloud.append.side_effect = SystemExit() if interrupted else AmbiguousWriteError("connection lost")
    if interrupted:
        with pytest.raises(SystemExit):
            _publish_next(cloud)
    else:
        assert _publish_next(cloud)
    db.session.remove()
    cloud.append.side_effect = None
    assert _publish_next(cloud)
    assert not _publish_next(cloud)
    assert cloud.append.call_count == 2
    assert db.session.get(PestRecord, second).synced_at
    row = db.session.get(PestRecord, first)
    assert not row.synced_at and row.retry_at > utcnow() + timedelta(seconds=190)
    row.retry_at = utcnow() - timedelta(seconds=1)
    db.session.commit()
    assert _publish_next(cloud)
    assert db.session.get(PestRecord, first).synced_at


def test_postgres_v22_adds_only_pest_tables_and_parallel_workers_share_a_lease(postgres_app):
    with postgres_app.app_context():
        # Recreate the pre-upgrade schema in this test's isolated namespace.
        with db.engine.begin() as conn:
            PestPhoto.__table__.drop(conn)
            PestRecord.__table__.drop(conn)
            conn.execute(SchemaVersion.__table__.insert().values(version=22))
            inspector_id = conn.scalar(User.__table__.insert().values(
                username="existing", display_name="原帳號", password_hash="test-only", role="inspector",
                patrol_category="general").returning(User.id))
            before = set(inspect(conn).get_table_names())
        assert upgrade_schema(db.engine) == upgrade_schema(db.engine) == LATEST_VERSION
        assert set(inspect(db.engine).get_table_names()) == before | {"patrol_pest_records", "patrol_pest_photos"}
        key = enqueue(db.session.get(User, inspector_id), b"\xff\xd8\xfftest")
        cloud = Mock(spec=PestCloud)
        cloud.generate_ids.return_value = ["drive-file"]
        with db.engine.begin() as other:
            assert other.scalar(select(func.pg_try_advisory_xact_lock(SYNC_LOCK)))
            assert not _publish_next(cloud)
        assert _publish_next(cloud) and _publish_next(cloud)
        with postgres_app.app_context():
            assert _publish_next(cloud)
        assert not _publish_next(cloud)
        assert db.session.get(PestRecord, key).synced_at is not None
        cloud.append.assert_called_once()
        cloud.upload.assert_called_once()
