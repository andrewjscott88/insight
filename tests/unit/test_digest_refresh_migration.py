"""The opt-in refresh upgrade preserves calendars; rollback disables only an unrepresentable mode."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from insight import migrations


def test_refresh_upgrade_preserves_legacy_calendars_and_downgrade_fails_closed(
    empty_database_url: str,
) -> None:
    engine = create_engine(empty_database_url)
    try:
        migrations.upgrade(engine, '0034')
        with engine.begin() as db:
            for cadence in ('daily', 'weekly'):
                db.execute(
                    text(
                        'INSERT INTO digest_schedules '
                        '(cadence, enabled, timezone, local_time, weekday, generation, '
                        'next_run_at, updated_at, actor) '
                        'VALUES (:cadence, true, :zone, :time, 0, :generation, :next, :updated, :actor)'
                    ),
                    {
                        'cadence': cadence,
                        'zone': 'America/New_York',
                        'time': '07:00',
                        'generation': 'synthetic-' + cadence,
                        'next': '2026-12-08T12:00:00+00:00',
                        'updated': '2026-12-07T12:00:00+00:00',
                        'actor': 'user:admin',
                    },
                )
            before = [
                dict(row)
                for row in db.execute(text('SELECT * FROM digest_schedules ORDER BY cadence')).mappings()
            ]
        migrations.upgrade(engine, '0035')
        with engine.connect() as db:
            after = db.execute(text('SELECT * FROM digest_schedules ORDER BY cadence')).mappings().all()
            assert [
                {key: value for key, value in row.items() if key != 'refresh_minutes'} for row in after
            ] == before
            assert [row['refresh_minutes'] for row in after] == [0, 0]
        with pytest.raises(IntegrityError), engine.begin() as db:
            db.execute(text("UPDATE digest_schedules SET refresh_minutes=60 WHERE cadence='weekly'"))
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE digest_schedules SET refresh_minutes=120, timezone='UTC', local_time='00:00' "
                    "WHERE cadence='weekly'"
                )
            )
        migrations.downgrade(engine, '0034')
        assert 'refresh_minutes' not in {
            column['name'] for column in inspect(engine).get_columns('digest_schedules')
        }
        with engine.connect() as db:
            rows = db.execute(text('SELECT * FROM digest_schedules ORDER BY cadence')).mappings().all()
            assert rows[0] == before[0]
            assert not rows[1]['enabled']
            assert rows[1]['next_run_at'] is None
            assert rows[1]['generation'] == before[1]['generation']
        migrations.upgrade(engine, '0035')
        with engine.connect() as db:
            assert db.execute(text('SELECT refresh_minutes FROM digest_schedules')).scalars().all() == [0, 0]
    finally:
        engine.dispose()


def test_downgrade_disables_only_two_hour_source_schedules(empty_database_url: str) -> None:
    """Regression: the previous source UI cannot display enabled 120-minute schedule values."""
    engine = create_engine(empty_database_url)
    try:
        migrations.upgrade(engine, '0034')
        with engine.begin() as db:
            for interval in (0, 60, 120, 360, 1440):
                db.execute(
                    text(
                        'INSERT INTO schedules '
                        '(source_key, interval_minutes, enabled, next_run_at, updated_at, actor) '
                        'VALUES (:key, :interval, :enabled, :next, :updated, :actor)'
                    ),
                    {
                        'key': f'synthetic-{interval}',
                        'interval': interval,
                        'enabled': bool(interval),
                        'next': '2026-12-08T12:00:00+00:00' if interval else None,
                        'updated': '2026-12-07T12:00:00+00:00',
                        'actor': 'user:admin',
                    },
                )
            before = {
                row['source_key']: dict(row) for row in db.execute(text('SELECT * FROM schedules')).mappings()
            }
        migrations.upgrade(engine, '0035')
        with engine.connect() as db:
            upgraded = {
                row['source_key']: dict(row) for row in db.execute(text('SELECT * FROM schedules')).mappings()
            }
            assert upgraded == before
        migrations.downgrade(engine, '0034')
        with engine.connect() as db:
            after = {
                row['source_key']: dict(row) for row in db.execute(text('SELECT * FROM schedules')).mappings()
            }
            for key, original in before.items():
                expected = (
                    dict(original, enabled=False, next_run_at=None)
                    if original['interval_minutes'] == 120
                    else original
                )
                assert after[key] == expected
        migrations.upgrade(engine, '0035')
        with engine.connect() as db:
            restored = {
                row['source_key']: dict(row) for row in db.execute(text('SELECT * FROM schedules')).mappings()
            }
            assert restored == after
    finally:
        engine.dispose()
