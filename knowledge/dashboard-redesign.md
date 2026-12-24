# avai: dashboard redesign (first screen by priority)

Snapshot: `feat/dashboard-redesign` @ `65c7975` (2026-12-24). Verified by the full suite (1275 passed, 1 skipped) and a headless Chrome render of a seeded DB. Not verified: Windows and macOS rendering of the new page, 1366x768 look.

## Decisions (owner, 2026-12-24)
- Stay on Flask, HTMX, Tailwind; no new dependency. One page in zones, no tabs, no side drawer.
- Dark and sober; color only for risk (red malicious, amber suspicious) and monitor failure.
- Real-time was discussed and dropped: polling stays (15/30/60 s). Data only lands once per monitor cycle (60 to 300 s), only the auth and exec streams write between cycles.
- Verdict rule: RISK when the monitor is offline or a finding is malicious; ATTENTION for a suspicious finding, risk grade D or F, a collector failed in the last cycle, or the judge is off (nothing is classified); else SAFE. `unknown` does not change the badge.

## Where things are
- Rule: `src/avai/dashboard/verdict.py` (`HostVerdict`, `VerdictInputs`, `HostState`). It used to live in the app-mode branch of `partials/_triage.html` with no test; web mode had no verdict.
- Fragments in `src/avai/dashboard/routes/fragments.py`: `TriageFragment` (now builds the inputs), `ActionQueueFragment` (limit 8, uses the default findings query, which already sorts by severity and hides benign), `MonitorHealthFragment`, `BadgesFragment`. New templates: `_action_queue.html`, `_monitor_health.html`, `_badges.html`.
- `tests/test_contract_url_map.py` pins every route: a new fragment must be added there too.
- Findings query returns the list under `items`, not `rows`.
- `dashboard.html`: first grid has `data-first-screen`; the 13 other panels are `<details id="sec-<name>">`, closed, each with `data-section-badge`; a script at the end opens a section when a link points into it and keeps `aria-expanded` in step. Badges arrive by one hidden `hx-swap="none"` poll of `/fragments/badges` using out-of-band swaps.
- Tests: `tests/test_host_verdict.py`, `tests/test_dashboard_verdict_fragments.py` (seeded DB helper `SeededDashboard`; the control row must be created with `ensure_control_row` before a heartbeat counts as alive).

## Gotchas
- The repo's immutable-rules hook rejects boolean flag params, more than 3 params, module-level instances and magic numbers, also in tests; use `dataclasses.replace` and named constants.
- The global gitignore skips any `specs/` folder, so the design doc stays local: `docs/superpowers/specs/2026-12-24-dashboard-redesign-design.md`.
- Charts inside closed `<details>` were not checked in a browser beyond the DOM render.

## Next
Independent review of the branch (running when this was written), fix Critical or Important findings, push, PR into `dev`. See `README.md`.
