"""The verdict badge rule: one place decides risk, attention or safe.

It used to live inside partials/_triage.html as Jinja, untested and only for
app mode; web mode had no verdict at all."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

BAD_GRADES = frozenset({"D", "F"})


class HostState(Enum):
    SAFE = "safe"
    ATTENTION = "attention"
    RISK = "risk"


@dataclass(frozen=True)
class VerdictInputs:
    alive: bool
    malicious: int
    suspicious: int
    grade: str | None
    collectors_failed: int
    judge_on: bool = True


class HostVerdict:
    """Risk when the monitor is offline or a finding is malicious; attention
    for a suspicious finding, a D or F grade, a failed collector or the judge
    being off (nothing is classified, so "no threats" would mean nothing)."""

    def state(self, inputs: VerdictInputs) -> HostState:
        if not inputs.alive or inputs.malicious:
            return HostState.RISK
        if (
            inputs.suspicious
            or inputs.grade in BAD_GRADES
            or inputs.collectors_failed
            or not inputs.judge_on
        ):
            return HostState.ATTENTION
        return HostState.SAFE

    def reason(self, inputs: VerdictInputs) -> str:
        """The first cause, in the order the state is decided."""
        if not inputs.alive:
            return "monitor offline, data is stale"
        if inputs.malicious:
            return f"{inputs.malicious} malicious {self._plural(inputs.malicious, 'finding')}"
        if inputs.suspicious:
            return f"{inputs.suspicious} suspicious {self._plural(inputs.suspicious, 'finding')}"
        if inputs.grade in BAD_GRADES:
            return f"risk grade {inputs.grade}"
        if inputs.collectors_failed:
            return f"{inputs.collectors_failed} {self._plural(inputs.collectors_failed, 'collector')} failed in the last cycle"
        if not inputs.judge_on:
            return "judge is off, findings are not classified"
        return "no active threats"

    def _plural(self, count: int, noun: str) -> str:
        return noun if count == 1 else f"{noun}s"
