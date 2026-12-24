"""Tests for Sink.setup's tolerance of a concurrent schema bootstrap.

In the Docker deployment the monitor and the dashboard both call
Sink.setup() at startup against the same bind-mounted SQLite file. The
two bootstraps are not atomic, so the loser of a create_all/ALTER race
sees "table already exists" or "duplicate column name". Those are
benign — the resulting schema is identical — and must not crash a
container's startup. These tests pin that behaviour.
"""

from __future__ import annotations

import logging
import os
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

import pytest
from sqlalchemy import Column, Integer, String, create_engine, inspect, text
from sqlalchemy.exc import OperationalError

from avai.host_monitor.db_bootstrap import (
    BootstrapLock,
    BootstrapLockTimeout,
    ColumnMigration,
    DbPermissions,
    DdlRace,
)
from avai.host_monitor.models import Base
from avai.host_monitor.sink import Sink


class TestBenignConcurrentDDL:
    @pytest.mark.parametrize(
        "msg",
        [
            "(sqlite3.OperationalError) table runs already exists",
            "(sqlite3.OperationalError) duplicate column name: novel",
            "duplicate column name: cost_usd",
        ],
    )
    def test_recognised_as_benign(self, msg) -> None:
        assert DdlRace().is_benign(OperationalError(msg, None, Exception(msg)))

    @pytest.mark.parametrize(
        "msg",
        [
            "(sqlite3.OperationalError) database is locked",
            "(sqlite3.OperationalError) no such table: runs",
            "(sqlite3.OperationalError) disk I/O error",
        ],
    )
    def test_other_errors_not_benign(self, msg) -> None:
        assert not DdlRace().is_benign(OperationalError(msg, None, Exception(msg)))


class TestSetupTolerance:
    def test_setup_is_idempotent(self, tmp_path: Path) -> None:
        """Running setup twice on the same DB (the steady-state case) is a
        no-op the second time, not a crash."""
        db = tmp_path / "t.db"
        engine = create_engine(f"sqlite:///{db}")
        Sink.create(engine).setup()
        Sink.create(engine).setup()  # must not raise

    def test_create_all_race_is_swallowed(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A benign 'already exists' from create_all (a second process won the
        race, so the schema already exists) is tolerated; setup still completes
        and migrations run against the already-present tables."""
        db = tmp_path / "t.db"
        engine = create_engine(f"sqlite:///{db}")
        Sink.create(engine).setup()  # the winner already built the schema

        def _raise_exists(*_a, **_k):
            raise OperationalError("table runs already exists", None, Exception())

        monkeypatch.setattr(Base.metadata, "create_all", _raise_exists)
        Sink.create(engine).setup()  # must not raise

    def test_create_all_real_error_propagates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        db = tmp_path / "t.db"
        engine = create_engine(f"sqlite:///{db}")

        def _raise_locked(*_a, **_k):
            raise OperationalError("database is locked", None, Exception())

        monkeypatch.setattr(Base.metadata, "create_all", _raise_locked)
        with pytest.raises(OperationalError):
            Sink.create(engine).setup()

    def test_migrate_add_columns_tolerates_lost_alter_race(self, tmp_path: Path) -> None:
        """Simulate the duplicate-column race: a table is missing one ORM
        column on inspect, but the ALTER fails with 'duplicate column name'
        (another process added it first). _migrate_add_columns must skip it
        and keep going, not abort the whole migration."""
        db = tmp_path / "t.db"
        engine = create_engine(f"sqlite:///{db}")

        # A throwaway table registered on Base with two extra columns.
        table_name = "race_probe"
        if table_name not in Base.metadata.tables:
            from sqlalchemy import Table

            Table(
                table_name,
                Base.metadata,
                Column("id", Integer, primary_key=True),
                Column("a", String),
                Column("b", String),
            )
        try:
            # Create the table WITHOUT columns a/b so _migrate adds them...
            with engine.begin() as conn:
                conn.execute(
                    text(f"CREATE TABLE {table_name} (id INTEGER PRIMARY KEY)")
                )
                # ...but sneak column 'a' in first, so the ALTER for 'a'
                # collides while 'b' should still succeed.
                conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN a VARCHAR"))

            ColumnMigration(
                engine, logging.getLogger("test")
            ).add_missing()  # must not raise

            cols = {c["name"] for c in inspect(engine).get_columns(table_name)}
            assert {"id", "a", "b"} <= cols
        finally:
            Base.metadata.remove(Base.metadata.tables[table_name])


SETUP_THREADS = 8
HOLD_SECONDS = 0.3
SHORT_TIMEOUT = 0.2


class TestBootstrapLock:
    def test_concurrent_setups_on_a_fresh_db_do_not_fail(self, tmp_path: Path) -> None:
        """Regression: the monitor and the dashboard migrating one new DB
        crashed the loser (alembic_version exists, lost version update,
        unique key). Eight bootstraps at once must all finish."""
        db = tmp_path / "t.db"
        with ThreadPoolExecutor(SETUP_THREADS) as pool:
            runs = [pool.submit(self._setup, db) for _ in range(SETUP_THREADS)]
        assert [run.result() for run in runs] == [None] * SETUP_THREADS

    def _setup(self, db: Path) -> None:
        Sink.create(create_engine(f"sqlite:///{db}")).setup()

    def test_second_holder_waits_for_the_first(self, tmp_path: Path) -> None:
        order: list[str] = []
        first_in = threading.Event()
        lock_path = tmp_path / "t.lock"

        def first() -> None:
            with BootstrapLock(lock_path).held():
                first_in.set()
                time.sleep(HOLD_SECONDS)
                order.append("first done")

        thread = threading.Thread(target=first)
        thread.start()
        first_in.wait()
        with BootstrapLock(lock_path).held():
            order.append("second in")
        thread.join()
        assert order == ["first done", "second in"]

    def test_lock_times_out_with_its_own_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(BootstrapLock, "TIMEOUT_SECONDS", SHORT_TIMEOUT)
        holder = ExitStack()
        holder.enter_context(BootstrapLock(tmp_path / "t.lock").held())
        with pytest.raises(BootstrapLockTimeout, match="could not lock"):
            BootstrapLock(tmp_path / "t.lock").held().__enter__()
        holder.close()


class TestRelaxDbPermissions:
    """The monitor often runs as root while the dashboard runs unprivileged;
    both write the same SQLite file. setup() makes the dir + db files
    group-writable so a same-group dashboard can write the control_state row."""

    def test_setup_makes_db_group_writable(self, tmp_path: Path) -> None:
        db = tmp_path / "t.db"
        Sink.create(create_engine(f"sqlite:///{db}")).setup()
        assert stat.S_IMODE(db.stat().st_mode) & stat.S_IWGRP
        assert stat.S_IMODE(tmp_path.stat().st_mode) & stat.S_IWGRP

    def test_relax_covers_wal_and_shm_siblings(self, tmp_path: Path) -> None:
        db = tmp_path / "t.db"
        db.write_bytes(b"")
        for sibling in ("t.db-wal", "t.db-shm"):
            (tmp_path / sibling).write_bytes(b"")
            (tmp_path / sibling).chmod(0o600)
        DbPermissions().relax(db)
        for sibling in ("t.db-wal", "t.db-shm"):
            assert stat.S_IMODE((tmp_path / sibling).stat().st_mode) & stat.S_IWGRP

    def test_tolerates_permission_error_for_non_owner(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A dashboard running as a different user can't chmod the root-owned
        DB; the failed chmod must be swallowed, not crash startup."""
        db = tmp_path / "t.db"
        db.write_bytes(b"")

        def _denied(*_a, **_k):
            raise PermissionError("not the owner")

        monkeypatch.setattr(os, "chmod", _denied)
        DbPermissions().relax(db)  # must not raise
