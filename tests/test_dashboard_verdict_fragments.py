"""The verdict badge in the triage fragment, driven by a seeded database."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
from flask.testing import FlaskClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from avai.dashboard.app import DashboardApp
from avai.dashboard.config import DashboardConfig
from avai.dashboard.serve import DashboardSchema
from avai.host_monitor.enums import ThreatCategory, Verdict
from avai.host_monitor.judge import Judgment
from avai.host_monitor.models import CollectionRun, FileScanRow
from avai.host_monitor.runtime.row_source import MissingToolError
from avai.host_monitor.sink import Sink
from avai.host_monitor.sink_admin import ControlSeed

HEARTBEAT_PID = 1
HEARTBEAT_INTERVAL = 60
ONE_COLLECTOR = 1
HASH_WIDTH = 64
CONFIDENCE = 0.9
LOW_SCORE = 30


@dataclass(frozen=True)
class Scenario:
    alive: bool
    verdicts: tuple[Verdict, ...]
    collectors_failed: int
    grade: str | None = None
    judge: bool = True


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
        judgments = [self._judgment(verdict, started) for verdict in scenario.verdicts]
        if judgments:
            self._judge(sink, judgments, started)
        if scenario.grade is not None:
            self._grade(sink, scenario.grade, started)
        if scenario.alive:
            sink.ensure_control_row(
                ControlSeed(
                    interval=HEARTBEAT_INTERVAL,
                    judge_enabled=scenario.judge,
                    enrich_enabled=False,
                )
            )
            sink.write_heartbeat(
                pid=HEARTBEAT_PID, status="idle", current_interval=HEARTBEAT_INTERVAL
            )

    def add_missing_tool_error(self, collector: str) -> None:
        engine = create_engine(f"sqlite:///{self._db}")
        run = Session(engine).query(CollectionRun).one()
        error = MissingToolError("trust not found on PATH")
        Sink.create(engine).write_error(run.run_id, collector, error)

    def add_yara_match(self) -> None:
        with Session(create_engine(f"sqlite:///{self._db}")) as session:
            run = session.query(CollectionRun).one()
            session.add(
                FileScanRow(
                    run_id=run.run_id,
                    collected_at=run.started_at,
                    content_hash="fs1",
                    path="/usr/bin/evil",
                    sha256="a" * HASH_WIDTH,
                    rule="SUSP_Just_EICAR",
                    namespace="thor",
                    tags_json="[]",
                    meta_json="{}",
                    scan_source="bin_dirs",
                )
            )
            session.commit()

    def _grade(self, sink: Sink, grade: str, started: str) -> None:
        sink.write_risk_score(
            {
                "created_at": started,
                "score": LOW_SCORE,
                "grade": grade,
                "drivers_json": "[]",
                "explanation": "",
            }
        )

    def _judge(self, sink: Sink, judgments: list[Judgment], started: str) -> None:
        sink.write_judgments(judgments)
        hashes = [judgment.content_hash for judgment in judgments]
        sink.touch_judgments("launch_items", hashes, started)

    def _judgment(self, verdict: Verdict, started: str) -> Judgment:
        return Judgment(
            content_hash=uuid.uuid4().hex.ljust(HASH_WIDTH, "a"),
            collector="launch_items",
            verdict=verdict,
            category=ThreatCategory.PERSISTENCE,
            confidence=CONFIDENCE,
            reasoning=f"seeded {verdict.value}",
            remediation="x",
            model="m",
            created_at=started,
        )


class TestTriageVerdict:
    def test_malicious_finding_shows_at_risk(self, tmp_path: Path) -> None:
        scenario = Scenario(
            alive=True, verdicts=(Verdict.MALICIOUS,), collectors_failed=0
        )
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "At risk" in body
        assert "1 malicious finding" in body

    def test_suspicious_finding_shows_needs_attention(self, tmp_path: Path) -> None:
        scenario = Scenario(
            alive=True, verdicts=(Verdict.SUSPICIOUS,), collectors_failed=0
        )
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "Needs attention" in client.get("/fragments/triage").data.decode()

    def test_failed_collector_shows_needs_attention(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=ONE_COLLECTOR)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "Needs attention" in body
        assert "1 collector failed in the last cycle" in body

    def test_offline_monitor_shows_at_risk(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=False, verdicts=(), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "At risk" in client.get("/fragments/triage").data.decode()

    @pytest.mark.parametrize("grade", ["D", "F"])
    def test_bad_risk_grade_shows_needs_attention(
        self, tmp_path: Path, grade: str
    ) -> None:
        """Regression guard: the grade reaches the verdict through the route."""
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0, grade=grade)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "Needs attention" in body
        assert f"risk grade {grade}" in body

    def test_quiet_host_with_the_judge_off_needs_attention(
        self, tmp_path: Path
    ) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0, judge=False)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "Needs attention" in body
        assert "judge is off" in body

    def test_quiet_host_shows_protected(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "Protected" in client.get("/fragments/triage").data.decode()

    def test_web_mode_shows_the_same_verdict_band(self, tmp_path: Path) -> None:
        scenario = Scenario(
            alive=True, verdicts=(Verdict.MALICIOUS,), collectors_failed=0
        )
        client = SeededDashboard(tmp_path / "seed.db").web_client(scenario)
        body = client.get("/fragments/triage").data.decode()
        assert "At risk" in body
        assert "1 malicious finding" in body


HTTP_OK = 200
QUEUE_FINDINGS = 12
QUEUE_LIMIT = 8


class TestActionQueue:
    def test_orders_malicious_then_suspicious_then_unknown(
        self, tmp_path: Path
    ) -> None:
        verdicts = (Verdict.UNKNOWN, Verdict.SUSPICIOUS, Verdict.MALICIOUS)
        scenario = Scenario(alive=True, verdicts=verdicts, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/action-queue").data.decode()
        names = ("malicious", "suspicious", "unknown")
        order = [body.index(f"seeded {name}") for name in names]
        assert order == sorted(order)

    def test_caps_the_queue_and_links_to_all(self, tmp_path: Path) -> None:
        verdicts = (Verdict.SUSPICIOUS,) * QUEUE_FINDINGS
        scenario = Scenario(alive=True, verdicts=verdicts, collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/action-queue").data.decode()
        assert body.count("data-queue-row") == QUEUE_LIMIT
        assert f"see all {QUEUE_FINDINGS}" in body

    def test_benign_findings_stay_out(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(Verdict.BENIGN,), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/action-queue").data.decode()
        assert "data-queue-row" not in body

    def test_empty_queue_with_the_judge_off_says_why(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0, judge=False)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/action-queue").data.decode()
        assert "judge is off" in body
        assert "nothing needs action" not in body

    def test_empty_queue_with_the_judge_on_says_nothing_needs_action(
        self, tmp_path: Path
    ) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0, judge=True)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/action-queue").data.decode()
        assert "nothing needs action" in body
        assert "judge is off" not in body

    def test_empty_database_renders_an_empty_state(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=False, verdicts=(), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        response = client.get("/fragments/action-queue")
        assert response.status_code == HTTP_OK
        assert "nothing needs action" in response.data.decode()


PREVIOUS_FRAGMENTS = (
    "header-meta",
    "triage",
    "control",
    "overview",
    "resources",
    "incident",
    "vulnerabilities",
    "log-summary",
    "logs",
    "risk",
    "verdicts",
    "sysint",
    "findings",
    "network",
    "collection",
    "persistence",
    "file-scan",
    "auth-events",
)


INVESTIGATION_SECTIONS = 13


class TestFirstScreen:
    def _page(self, tmp_path: Path) -> str:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        return client.get("/").data.decode()

    def test_first_grid_holds_the_queue_and_the_health(self, tmp_path: Path) -> None:
        page = self._page(tmp_path)
        first_grid = page.index("data-first-screen")
        assert first_grid < page.index("/fragments/action-queue")
        assert first_grid < page.index("/fragments/monitor-health")
        assert page.index("/fragments/monitor-health") < page.index("<details")

    def test_every_previous_fragment_is_still_on_the_page(self, tmp_path: Path) -> None:
        page = self._page(tmp_path)
        missing = [
            name for name in PREVIOUS_FRAGMENTS if f"/fragments/{name}" not in page
        ]
        assert missing == []

    def test_investigation_sections_start_collapsed(self, tmp_path: Path) -> None:
        page = self._page(tmp_path)
        assert page.count("<details") == INVESTIGATION_SECTIONS
        assert "<details open" not in page

    def test_every_summary_carries_a_badge_and_aria(self, tmp_path: Path) -> None:
        page = self._page(tmp_path)
        assert page.count("<summary") == page.count("data-section-badge")
        assert "aria-controls" in page

    def test_badges_fragment_counts_yara_matches_and_names_vulnerabilities(
        self, tmp_path: Path
    ) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0)
        seeded = SeededDashboard(tmp_path / "seed.db")
        client = seeded.app_client(scenario)
        seeded.add_yara_match()
        body = client.get("/fragments/badges").data.decode()
        assert re.search(r'id="badge-file-scan"[^>]*>1<', body)
        assert 'id="badge-vulnerabilities"' in body

    def test_badges_fragment_reports_active_findings(self, tmp_path: Path) -> None:
        scenario = Scenario(
            alive=True,
            verdicts=(Verdict.SUSPICIOUS, Verdict.MALICIOUS),
            collectors_failed=0,
        )
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/badges").data.decode()
        assert 'id="badge-findings"' in body
        assert 'hx-swap-oob="true"' in body
        assert ">2<" in body


TWO_FAILED = 2
COLLECTORS_TOTAL_WITH_TWO_FAILED = 3


class TestMonitorHealth:
    def test_healthy_cycle_shows_all_collectors_ok(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/monitor-health").data.decode()
        assert "1/1" in body
        assert "data-health-failed" not in body

    def test_failed_collectors_are_counted_and_marked(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=TWO_FAILED)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        body = client.get("/fragments/monitor-health").data.decode()
        assert f"1/{COLLECTORS_TOTAL_WITH_TWO_FAILED}" in body
        assert "data-health-failed" in body

    def test_skipped_tool_is_listed_without_red(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=True, verdicts=(), collectors_failed=0)
        seeded = SeededDashboard(tmp_path / "seed.db")
        client = seeded.app_client(scenario)
        seeded.add_missing_tool_error("trusted_roots")
        body = client.get("/fragments/monitor-health").data.decode()
        listed = re.search(
            r'<ul class="([^"]*)" aria-label="latest collector errors"', body
        )
        assert "trusted_roots" in body
        assert listed is not None
        assert "text-red-300" not in listed.group(1)

    def test_offline_monitor_is_marked(self, tmp_path: Path) -> None:
        scenario = Scenario(alive=False, verdicts=(), collectors_failed=0)
        client = SeededDashboard(tmp_path / "seed.db").app_client(scenario)
        assert "offline" in client.get("/fragments/monitor-health").data.decode()

    def test_database_without_a_cycle_says_so(self, tmp_path: Path) -> None:
        db = tmp_path / "bare.db"
        DashboardSchema().ensure(str(db))
        app = DashboardApp(DashboardConfig(db_path=str(db))).build()
        response = app.test_client().get("/fragments/monitor-health")
        assert response.status_code == HTTP_OK
        assert "no cycle yet" in response.data.decode()
