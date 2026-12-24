# avai: Windows and Docker checks

Snapshot: `dev` @ `a4247a7` (2026-12-23). Verified by running commands on `ssh w` and in Docker; macOS was not run by hand.

## Host `w`
- Windows 11 Pro 10.0.26300, user `iklob` is an administrator, key login works from the ThinkPad (key file name only: `~/.ssh/id_ed25519.pub`, installed in `C:\ProgramData\ssh\administrators_authorized_keys`).
- Default ssh shell is `cmd`, so nested quotes break PowerShell one-liners. Send data through stdin or a script file.
- `winget` fails over ssh: `0x8a15000f : Data required by the source is missing`. No git on the host; copy the repo with `git ls-files -z | tar --null -T - -cf x.tar`, `scp`, then `tar -xf`.
- uv 0.14.0 in `C:\Users\iklob\.local\bin`. Tests: `uv run --frozen --python 3.12 --extra dev pytest -q -p no:cacheprovider tests` with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`.
- Docker Desktop is installed but needs a logged-in user. Docker Engine runs inside WSL distro `dockerhost` (Ubuntu 24.04); start it with `wsl.exe -d dockerhost -u root -- dockerd`, it does not stay up. WSL 3.0.5 was installed from the GitHub MSI because `wsl --install` printed only the "not installed" stub over ssh.
- Left on `C:\Users\iklob`: `DockerInstaller.exe`, `wsl.msi`, `ubuntu.tar.gz`, `avai*.tar`, `mon\`, `pytest*.log`.

## Measured
- Windows suite before the fixes: 1174 passed, 64 skipped. After: 1178 passed, 64 skipped (118 s).
- Native monitor on Windows, 3 cycles: before the fix `processes` failed every cycle (`invalid attr names 'num_fds', 'uids'`); after, `ok=27` and no failed collector. Dashboard `GET /` returned 200.
- Image `iklob1/avai:latest` (0.10.0): first cycle `ok=35 failed=0`, healthy, 337 MiB; the dashboard exited once on a fresh volume.
- Rebuilt image with the lock: 24 fresh starts, 0 failures (before: 4 of 24).

## Bugs fixed (PR #47)
- `SystemMetrics.process_table` in `src/avai/host_monitor/runtime/probes.py` now drops attributes `psutil.Process` does not define.
- `BootstrapLock` in `src/avai/host_monitor/db_bootstrap.py`: monitor and dashboard took turns on a lock file `<db>.bootstrap.lock` (`fcntl` on POSIX, `msvcrt` on Windows). Retrying on the loser's error was tried first and did not hold: four different messages showed up.
- `tests/test_observability.py` read a private Sentry attribute renamed in sentry-sdk 3; fixed for 2.x and 3.x. CI installs the newest dependencies, so this class of break shows up there first.

## Not covered
macOS by hand, Windows without administrator, the YARA pack on Windows, the LLM judge, live threat-intel APIs, PyInstaller, Sentry delivery.

See also `../docs/KNOWLEDGE.md` section 11 and `dashboard-redesign.md`.
