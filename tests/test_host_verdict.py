"""The rule behind the dashboard verdict badge: risk, attention or safe."""

from __future__ import annotations

from dataclasses import replace

import pytest

from avai.dashboard.verdict import HostState, HostVerdict, VerdictInputs

ONE = 1
TWO_FINDINGS = 2
THREE_FINDINGS = 3
FIVE_FINDINGS = 5
TWO_FAILED_COLLECTORS = 2


class Hosts:
    def quiet(self) -> VerdictInputs:
        """A healthy host; a test overrides only what it is about."""
        return VerdictInputs(
            alive=True, malicious=0, suspicious=0, grade="A", collectors_failed=0
        )


class TestHostState:
    def test_offline_monitor_is_risk_even_with_no_findings(self) -> None:
        assert (
            HostVerdict().state(replace(Hosts().quiet(), alive=False)) is HostState.RISK
        )

    def test_malicious_finding_is_risk(self) -> None:
        assert (
            HostVerdict().state(replace(Hosts().quiet(), malicious=ONE))
            is HostState.RISK
        )

    def test_suspicious_finding_is_attention(self) -> None:
        state = HostVerdict().state(replace(Hosts().quiet(), suspicious=TWO_FINDINGS))
        assert state is HostState.ATTENTION

    @pytest.mark.parametrize("grade", ["D", "F"])
    def test_bad_grade_is_attention(self, grade: str) -> None:
        assert (
            HostVerdict().state(replace(Hosts().quiet(), grade=grade))
            is HostState.ATTENTION
        )

    def test_failed_collector_is_attention(self) -> None:
        state = HostVerdict().state(replace(Hosts().quiet(), collectors_failed=ONE))
        assert state is HostState.ATTENTION

    def test_judge_off_is_attention_because_nothing_is_classified(self) -> None:
        inputs = replace(Hosts().quiet(), judge_on=False)
        assert HostVerdict().state(inputs) is HostState.ATTENTION

    def test_judge_off_does_not_hide_a_malicious_finding(self) -> None:
        inputs = replace(Hosts().quiet(), judge_on=False, malicious=ONE)
        assert HostVerdict().state(inputs) is HostState.RISK

    def test_quiet_host_is_safe(self) -> None:
        assert HostVerdict().state(Hosts().quiet()) is HostState.SAFE

    def test_no_risk_row_yet_is_safe(self) -> None:
        assert (
            HostVerdict().state(replace(Hosts().quiet(), grade=None)) is HostState.SAFE
        )


class TestHostReason:
    def test_offline_comes_before_everything(self) -> None:
        inputs = replace(
            Hosts().quiet(),
            alive=False,
            malicious=THREE_FINDINGS,
            suspicious=ONE,
            grade="F",
            collectors_failed=TWO_FAILED_COLLECTORS,
        )
        assert HostVerdict().reason(inputs) == "monitor offline, data is stale"

    def test_malicious_comes_before_suspicious(self) -> None:
        inputs = replace(
            Hosts().quiet(), malicious=TWO_FINDINGS, suspicious=FIVE_FINDINGS, grade="F"
        )
        assert HostVerdict().reason(inputs) == "2 malicious findings"

    def test_single_finding_is_not_pluralized(self) -> None:
        reason = HostVerdict().reason(replace(Hosts().quiet(), suspicious=ONE))
        assert reason == "1 suspicious finding"

    def test_grade_comes_before_collectors(self) -> None:
        inputs = replace(Hosts().quiet(), grade="D", collectors_failed=ONE)
        assert HostVerdict().reason(inputs) == "risk grade D"

    def test_failed_collectors_reason(self) -> None:
        inputs = replace(Hosts().quiet(), collectors_failed=TWO_FAILED_COLLECTORS)
        assert HostVerdict().reason(inputs) == "2 collectors failed in the last cycle"

    def test_single_failed_collector_is_not_pluralized(self) -> None:
        reason = HostVerdict().reason(replace(Hosts().quiet(), collectors_failed=ONE))
        assert reason == "1 collector failed in the last cycle"

    def test_judge_off_reason(self) -> None:
        reason = HostVerdict().reason(replace(Hosts().quiet(), judge_on=False))
        assert reason == "judge is off, findings are not classified"

    def test_failed_collectors_come_before_judge_off(self) -> None:
        inputs = replace(Hosts().quiet(), judge_on=False, collectors_failed=ONE)
        assert HostVerdict().reason(inputs) == "1 collector failed in the last cycle"

    def test_quiet_host_reason(self) -> None:
        assert HostVerdict().reason(Hosts().quiet()) == "no active threats"
