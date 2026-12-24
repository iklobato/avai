# Dashboard First Screen by Priority Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The first screen of the dashboard shows a verdict band, an action queue and monitor health; the other panels sit below, collapsed.

**Architecture:** The verdict rule moves out of `partials/_triage.html` into a tested Python class. Two new fragments (action queue, monitor health) are composed with the existing triage fragment into the first-screen grid. The remaining 16 fragments are wrapped in `<details>` sections. No data model change, no new dependency.

**Tech Stack:** Flask, Jinja, HTMX, Tailwind (vendored), Chart.js (vendored), pytest.

**Spec:** `docs/superpowers/specs/2026-12-24-dashboard-redesign-design.md` (local, the folder is gitignored)

## Global Constraints

- No new dependency, no build step: Flask, HTMX, Tailwind and Chart.js stay as vendored in `src/avai/static/vendor/`.
- Python follows `~/.claude/code-imutatble-rules.md`: every function in a class, `__init__` only assigns, at most 3 params, methods at most 20 lines, no `elif`, Enum for categories, type hints everywhere.
- Color only for risk (red `malicious`, amber `suspicious`) and monitor failure; all else neutral slate.
- Every fragment route keeps returning 200 on an empty database (baseline: 18 fragments).
- Works on Linux, macOS, Windows and the Docker image; templates use no OS specific code.
- Run tests with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 AVAI_TELEMETRY=0 uv run --frozen --extra dev pytest -q -p no:cacheprovider tests`.
- Branch `feat/dashboard-redesign` off `dev`; PR into `dev`; never commit to `dev` or `main`.
- Commits and PR text: plain English, no em dash, no trailing period.

## Review Focus

- Empty database: first screen shows "safe"-or-"no data" without a 500 or a blank band
- Monitor offline with zero findings: selo must be `RISK`, never `SAFE`
- Grade D or F with zero findings: `ATTENTION`
- `collectors_failed > 0` on the latest run with zero findings: `ATTENTION`
- 500 or more findings: the action queue stays capped and the fragment stays fast
- Collapsed section with a risk inside: the badge still shows the count while closed
- Keyboard only: every section opens with Enter or Space and exposes `aria-expanded`

---

### Task 1: HostVerdict rule

**Files:**
- Create: `src/avai/dashboard/verdict.py`
- Test: `tests/test_host_verdict.py`

**Interfaces:**
- Produces: `class HostState(Enum)` with `SAFE`, `ATTENTION`, `RISK`.
- Produces: `@dataclass(frozen=True) class VerdictInputs` with `alive: bool`, `malicious: int`, `suspicious: int`, `grade: str | None`, `collectors_failed: int`.
- Produces: `class HostVerdict` with `state(self, inputs: VerdictInputs) -> HostState` and `reason(self, inputs: VerdictInputs) -> str`.

- [ ] **Step 1: Write the failing tests** in `tests/test_host_verdict.py`, one per row, asserting `HostVerdict().state(...)`:
  - offline, no findings -> `RISK`
  - alive, `malicious=1` -> `RISK`
  - alive, `suspicious=2`, `malicious=0` -> `ATTENTION`
  - alive, nothing, `grade="D"` and `grade="F"` -> `ATTENTION`
  - alive, nothing, `collectors_failed=1` -> `ATTENTION`
  - alive, nothing, `grade="A"`, `collectors_failed=0` -> `SAFE`
  - alive, nothing, `grade=None` (no risk row yet) -> `SAFE`
  - `reason` returns the highest cause first: offline text, then malicious count, then suspicious count, then grade, then failed collectors, then "no active threats"
- [ ] **Step 2: Run** `pytest tests/test_host_verdict.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `HostVerdict` in `src/avai/dashboard/verdict.py`. Order of checks: not alive, malicious, then suspicious or grade in `{"D","F"}` or collectors_failed, else SAFE. Use guard clauses, no `elif`; name the grade set as a constant.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat(dashboard): host verdict rule in one tested class`.

### Task 2: Triage fragment uses HostVerdict

**Files:**
- Modify: `src/avai/dashboard/routes/fragments.py` (`TriageFragment`, around lines 160-190)
- Modify: `src/avai/templates/partials/_triage.html` (both app mode and web mode branches)
- Test: `tests/test_dashboard.py` (new class `TestTriageVerdict`)

**Interfaces:**
- Consumes: `HostVerdict`, `VerdictInputs`, `HostState` (Task 1); `CollectionRun.collectors_failed` from `RunQueries(session).latest_run()`.
- Produces: the triage template context gains `state: HostState` and `reason: str`; it no longer computes the state itself.

- [ ] **Step 1: Write failing tests** with the Flask test client on a temp DB (pattern of `tests/test_dashboard.py`): seed a finding with verdict `malicious` and a fresh heartbeat, GET `/fragments/triage`, assert the body contains the label for risk; repeat for suspicious (attention) and for an empty DB (monitor never seen, so risk).
- [ ] **Step 2: Run** the new class. Expected: FAIL.
- [ ] **Step 3: Build `VerdictInputs`** in `TriageFragment.dispatch_request` (move the building into a private method to keep the method under 20 lines) and pass `state` and `reason` to the template.
- [ ] **Step 4: Replace** the `{% if (not alive) or active_malicious %}` block and the matching web-mode logic in `_triage.html` with `state == HostState.RISK` style checks on a string value (`state.value`), so app and web modes share one source.
- [ ] **Step 5: Run** the new class and the whole dashboard tests. Expected: PASS.
- [ ] **Step 6: Commit** `refactor(dashboard): triage template reads the verdict instead of computing it`.

### Task 3: Action queue fragment

**Files:**
- Create: `src/avai/templates/partials/_action_queue.html`
- Modify: `src/avai/dashboard/routes/fragments.py` (new `ActionQueueFragment`, registered next to `/fragments/triage` near line 533)
- Test: `tests/test_dashboard.py` (class `TestActionQueue`)

**Interfaces:**
- Consumes: `FindingsPanel(session).findings(FindingsQuery(...))` returning `{"rows": [...], "total": int}`.
- Produces: route `GET /fragments/action-queue`, endpoint name `fragment_action_queue`, class `ActionQueueFragment(ServiceView)`.

- [ ] **Step 1: Write failing tests**: with 1 malicious, 2 suspicious and 1 unknown finding, the body lists them in that order (malicious, suspicious, unknown); with 60 findings only `QUEUE_LIMIT` rows render and a "see all N" link to `#findings` shows; empty DB renders an empty state, status 200.
- [ ] **Step 2: Run** `pytest tests/test_dashboard.py -k ActionQueue -q`. Expected: FAIL (404).
- [ ] **Step 3: Implement** `ActionQueueFragment` with `QUEUE_LIMIT = 8`. Sort by verdict rank, then recency, using the existing `FindingSortKey` and `SortOrder` if they give that order, otherwise rank in the class. Row shows name, kind, age; color only on the verdict dot.
- [ ] **Step 4: Run** the same tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(dashboard): action queue fragment sorted by verdict`.

### Task 4: Monitor health fragment

**Files:**
- Create: `src/avai/templates/partials/_monitor_health.html`
- Modify: `src/avai/dashboard/routes/fragments.py` (new `MonitorHealthFragment`, route `/fragments/monitor-health`)
- Test: `tests/test_dashboard.py` (class `TestMonitorHealth`)

**Interfaces:**
- Consumes: `RunQueries(session).latest_run()` (`collectors_ok`, `collectors_failed`, start time), `ControlReader`, `MonitorLiveness`, and the resource figures the existing `/fragments/resources` already reads (CPU, memory); DB size from the file behind the engine URL (`engine.url.database`, never string slicing).
- Produces: route `GET /fragments/monitor-health`, endpoint `fragment_monitor_health`.

- [ ] **Step 1: Write failing tests**: with a run of `collectors_ok=35, collectors_failed=0` the body shows `35/35` and no failure color class; with `collectors_failed=2` the body shows `33/35` and the failure marker; empty DB returns 200 with "no cycle yet".
- [ ] **Step 2: Run** the class. Expected: FAIL (404).
- [ ] **Step 3: Implement** the fragment and template; last error line comes from the existing errors query if one exists, otherwise omit the line and say so in the PR.
- [ ] **Step 4: Run** the class. Expected: PASS.
- [ ] **Step 5: Commit** `feat(dashboard): monitor health fragment`.

### Task 5: First-screen layout and collapsed investigation

**Files:**
- Modify: `src/avai/templates/dashboard.html` (header nav lines 204-222, triage section line 246, the section list lines 252-400)
- Create: `src/avai/templates/partials/_badges.html` and route `GET /fragments/badges` (`BadgesFragment`) returning `<span hx-swap-oob="true" id="badge-<section>">` elements
- Test: `tests/test_dashboard.py` (class `TestFirstScreen`)

**Interfaces:**
- Consumes: `/fragments/triage` (Task 2), `/fragments/action-queue` (Task 3), `/fragments/monitor-health` (Task 4).
- Produces: `<main>` order: triage band, then a two column grid (action queue left, monitor health right), then `<details>` sections for the other fragments; each `<summary>` has `aria-controls`, and a badge span `id="badge-<name>"`.

- [ ] **Step 1: Write failing tests** against `GET /`: the HTML contains `/fragments/action-queue` and `/fragments/monitor-health` inside the first grid; every previous fragment URL (the 18 in the baseline) is still present; the investigation sections are `<details>` and none has the `open` attribute by default; every `<summary>` is followed by a badge span.
- [ ] **Step 2: Run** `pytest tests/test_dashboard.py -k FirstScreen -q`. Expected: FAIL.
- [ ] **Step 3: Rewrite `<main>`** as described. A `<details>` element is keyboard operable by default; keep `hx-trigger="load"` fragments inside closed sections lazy by using `hx-trigger="toggle from:closest details once"` so closed panels do not poll. Section state is session only. Move `control` (pause, scan now) next to the monitor health block.
- [ ] **Step 4: Add `BadgesFragment`** returning counts from existing queries for the sections that have a count today (findings, vulnerabilities, persistence, file scan, auth events); sections without a count get no badge value, only the empty span. Poll it every 60 s from the header.
- [ ] **Step 5: Update the jump nav** to the new section ids and keep it sticky.
- [ ] **Step 6: Run** the whole suite. Expected: PASS, including the 18-fragment 200 test.
- [ ] **Step 7: Check by eye** at 1440x900 and 1366x768 (`avai dashboard --db <seeded db> --port 8799` plus the browser tools, text snapshot first, one screenshot reduced to 1024 px): verdict, queue and health visible without scrolling.
- [ ] **Step 8: Commit** `feat(dashboard): first screen by priority, collapsed investigation sections`.

### Task 6: Docs and release notes

**Files:**
- Modify: `CHANGELOG.md` (Unreleased, section Changed)
- Modify: `docs/KNOWLEDGE.md` (code map: `dashboard/verdict.py`; section 9 open work)

- [ ] **Step 1:** Add the changelog line and the code map entry.
- [ ] **Step 2: Run** the whole suite and `uv run --frozen ruff check` on the touched files; no new findings against `dev`.
- [ ] **Step 3: Commit** `docs: dashboard first screen and verdict rule`, push the branch, open the PR into `dev`.
