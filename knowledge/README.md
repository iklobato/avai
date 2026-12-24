# avai: knowledge index

Snapshot: `feat/dashboard-redesign` @ `65c7975` (2026-12-24). Verified by running the test suite (1275 passed, 1 skipped on Linux), a Chrome headless render at 1440x900 and 24 fresh Docker starts. Not read: the macOS code path (only CI covers it), `landing-page/`, `web/`.

Older, broader project state lives in `../docs/KNOWLEDGE.md` (commands, code map, rules). This folder only holds what the 2026-12-23/24 sessions added.

## Status at a glance
- **Done:** PR https://github.com/iklobato/avai/pull/47 merged into `dev` (Windows `processes` collector fix, bootstrap lock for the Docker first-start race). Dashboard first-screen redesign implemented on `feat/dashboard-redesign`, 6 commits, not pushed, no PR yet.
- **Discovered:** see `windows-and-docker-checks.md` and `dashboard-redesign.md`.
- **Next steps:** (1) read the independent review of the redesign branch and fix Critical or Important findings with a failing test first; (2) push the branch and open a PR into `dev`; (3) when the owner asks, cut `v0.10.1` so `iklob1/avai:latest` gets the race fix.
- **What's left:** the published image `iklob1/avai:latest` is still the 2026-10-27 build (digest `sha256:33b5494c...`) and still has the first-start race. Only the findings panel has a badge count in the new collapsed sections. The 1366x768 render was taken but not looked at.
- **Monitor:** CI of the redesign PR on all three OSes; Sentry `avai-cli` for new events after the next release.

## Topics
- `windows-and-docker-checks.md`: how `ssh w` was set up and what was measured on Windows and in the image.
- `dashboard-redesign.md`: the first-screen design, the verdict rule and the decisions behind it.

## Session log
- 2026-12-23: tested avai on Windows (`ssh w`) and in `iklob1/avai:latest`; fixed two bugs; PR #47 merged into `dev`.
- 2026-12-24: designed and built the dashboard first screen; plan at `../docs/superpowers/plans/2026-12-24-dashboard-redesign.md` (committed), spec local only because the global gitignore skips `specs/`.
