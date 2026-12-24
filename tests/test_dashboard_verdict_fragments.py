"""The verdict badge in the triage fragment, driven by a seeded database."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from flask.testing import FlaskClient
from sqlalchemy import create_engine

from avai.dashboard.app import DashboardApp
from avai.dashboard.config import DashboardConfig
from avai.host_monitor.enums import ThreatCategory, Verdict
from avai.host_monitor.judge import Judgment
from avai.host_monitor.sink import Sink
from avai.host_monitor.sink_admin import ControlSeed

HEARTBEAT_PID = 1
HEARTBEAT_INTERVAL = 60
ONE_COLLECTOR = 1
HASH_WIDTH = 64
CONFIDENCE = 0.9


@dataclass(frozen=True)
class Scenario:
    alive: bool
    verdict: Verdict | None
    collectors_failed: int


class SeededDashboard:
    """Builds a dashboard on a temp DB shaped like one scenario."""

    def __init__(self, db: Path) -> None:
        self._db = db

    def app_client(self, scenario: Scenario) -> FlaskClient:
        return self._client(
            scenario, DashboardConfig(db_path=str(self._db), app_mode=True)
        )

    def web_client(self, scenario: Scenario) -> FlaskClient:
        return self._client(
            scenario, DashboardConfig(db_path=str(self._db), app_mode=False)
        )

    def _client(self, scenario: Scenario, config: DashboardConfig) -> FlaskClient:
        sink = Sink.create(create_engine(f"sqlite:///{self._db}"))
        sink.setup()
        self._seed(sink, scenario)
        app = DashboardApp(config).build()
        app.config["TESTING"] = True
        return app.test_client()

    def _seed(self, sink: Sink, scenario: Scenario) -> None:
        run_id, started = sink.start_run("h", HEARTBEAT_INTERVAL)
        sink.end_run(run_id, ok=ONE_COLLECTOR, failed=scenario.collectors_failed)
        if scenario.verdict is not None:
            self._judge(sink, scenario.verdict, started)
        if scenario.alive:
            sink.ensure_control_row(
                ControlSeed(
                    interval=HEARTBEAT_INTERVAL,
                    judge_enabled=False,
                    enrich_enabled=False,
                )
            )
            sink.write_heartbeat(
                pid=HEARTBEAT_PID, status="idle", current_interval=HEARTBEAT_INTERVAL
            )

    def _judge(self, sink: Sink, verdict: Verdict, started: str) -> None:
        content_hash = "a" * HASH_WIDTH
        sink.write_judgments(
            [
                Judgment(
                    content_hash=content_hash,
                    collector="launch_items",
                    verdict=verdict,
                    category=ThreatCategory.PERSISTENCE,
                    confidence=CONFIDENCE,
                    reasoning="seeded",
                    remediation="x",
                    model="m",
                    created_at=started,
                )
            ]
        )
        sink.touch_judgments("launch_items", [content_hash], started)


class TestTriageVerdict:
    def test_malicious_finding_shows_at_risk(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdict=Verdict.MALICIOUS, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "At risk" in body
        assert "1 malicious finding" in body

    def test_suspicious_finding_shows_needs_attention(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdict=Verdict.SUSPICIOUS, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "Needs attention" in client.get("/fragments/triage").data.decode()

    def test_failed_collector_shows_needs_attention(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdict=None, collectors_failed=ONE_COLLECTOR)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "Needs attention" in body
        assert "1 collector failed in the last cycle" in body

    def test_offline_monitor_shows_at_risk(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=False, verdict=None, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "At risk" in client.get("/fragments/triage").data.decode()

    def test_quiet_host_shows_protected(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdict=None, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "Protected" in client.get("/fragments/triage").data.decode()

    def test_web_mode_shows_the_same_verdict_band(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdict=Verdict.MALICIOUS, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").web_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "At risk" in body
        assert "1 malicious finding" in body
