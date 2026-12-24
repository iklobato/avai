"""A collector whose tool is not installed is skipped, not counted as failed."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from avai.host_monitor.judge import NullJudge
from avai.host_monitor.models import CollectionRun, CollectorErrorRow, ProcessRow
from avai.host_monitor.runner import Runner, RunnerConfig
from avai.host_monitor.runtime.row_source import MissingToolError
from avai.host_monitor.sink import Sink

LOOKBACK_MIN = 5


class _Collector:
    model = ProcessRow
    judge_enabled = False
    judge_fields = ()
    judge_hints = ""

    def __init__(self, name: str, error: Exception | None) -> None:
        self.name = name
        self._error = error

    def collect(self) -> list[dict]:
        if self._error is not None:
            raise self._error
        return []


@pytest.fixture
def sink() -> Sink:
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}
    )
    built = Sink.create(engine)
    built.setup()
    return built


class TestMissingTool:
    def _run(self, sink: Sink, collectors: list[Any]) -> tuple[str, int, int]:
        config = RunnerConfig(sink, collectors, [], NullJudge(), LOOKBACK_MIN)
        return Runner.create(config).run_once()

    def test_missing_tool_is_not_counted_as_failed(self, sink: Sink) -> None:
        collectors = [
            _Collector("fine", None),
            _Collector("trusted_roots", MissingToolError("trust not found on PATH")),
        ]
        _, ok, failed = self._run(sink, collectors)
        assert (ok, failed) == (1, 0)

    def test_missing_tool_is_still_recorded_with_its_reason(self, sink: Sink) -> None:
        collectors = [
            _Collector("trusted_roots", MissingToolError("trust not found on PATH"))
        ]
        self._run(sink, collectors)
        with Session(sink.engine) as session:
            error = session.execute(select(CollectorErrorRow)).scalar_one()
        assert "trust not found on PATH" in error.message

    def test_real_failure_still_counts_as_failed(self, sink: Sink) -> None:
        collectors = [_Collector("processes", RuntimeError("boom"))]
        run_id, ok, failed = self._run(sink, collectors)
        with Session(sink.engine) as session:
            stored = session.get(CollectionRun, run_id)
            assert (ok, failed, stored.collectors_failed) == (0, 1, 1)
