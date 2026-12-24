"""Characterization tests for the collectors the rest of the suite does not
reach. They pin today's rows through ``collect()``, faking the OS at the
module boundary (``subprocess.run``, ``shutil.which``, ``psutil``) or with a
temp tree under ``HOST_PREFIX`` / ``HOME``, so they keep passing while the
collectors move between modules."""

from __future__ import annotations

import json
import logging
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

from avai.host_monitor.collectors import (
    HostJournal,
    BluetoothCollector,
    BrowserExtensionsCollector,
    CapturedPackets,
    DnsQueriesCollector,
    FileIntegrityCollector,
    HostsFileCollector,
    InstalledAppsCollector,
    KernelExtensionsCollector,
    LaunchItemsCollector,
    LinuxAuthEventsCollector,
    LinuxBluetoothCollector,
    LinuxInstalledAppsCollector,
    LinuxProcessExecCollector,
    LinuxSystemIntegrityCollector,
    LinuxUsbDevicesCollector,
    LinuxWifiCollector,
    ListeningPortsCollector,
    MdmProfilesCollector,
    MountsCollector,
    NetworkFlowsCollector,
    NetworkInterfacesCollector,
    PrivilegeConfigCollector,
    ProcessCollector,
    ProcessConnectionResolver,
    QuarantineCollector,
    SetuidFilesCollector,
    SshAuthorizedKeysCollector,
    SystemExtensionsCollector,
    SystemIntegrityCollector,
    TcpdumpCapture,
    UsbDevicesCollector,
    WifiCollector,
)
from avai.host_monitor.collectors.integrity import (
    LinuxSecurityPosture,
    ServiceProbes,
)
from avai.host_monitor.collectors.logs import TAIL_BYTES, JournalReader, LogFileTail
from avai.host_monitor.collectors.software import ExtensionReaders
from avai.host_monitor.enums import Browser
from avai.host_monitor.runtime import (
    PsutilPortInspector,
    CommandRunner,
    DiskMetrics,
    FrozenClock,
    HostIo,
    HostPaths,
    PsutilConnections,
    SystemMetrics,
)

# These classes drive the macOS and Linux collectors over a fake POSIX
# layout (forward-slash joins, a sysfs name with a colon). Those collectors
# never run on Windows, where the paths and file names do not hold.
_posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="macOS / Linux collector over a POSIX layout"
)


class FakeRun:
    """Stands in for ``subprocess.run``. ``answer(cmd)`` returns
    ``(stdout, returncode, stderr)`` as text, or an exception to raise;
    bytes are handed back unless the caller asked for ``text=True``."""

    def __init__(self, answer):
        self._answer = answer
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        result = self._answer(list(cmd))
        if isinstance(result, BaseException):
            raise result
        stdout, returncode, stderr = result
        if not kwargs.get("text"):
            stdout, stderr = stdout.encode(), stderr.encode()
        return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)


def _on_path(monkeypatch: pytest.MonkeyPatch, *tools):
    monkeypatch.setattr(
        shutil, "which", lambda name: f"/usr/bin/{name}" if name in tools else None
    )


def _fake_run(monkeypatch: pytest.MonkeyPatch, answer) -> FakeRun:
    run = FakeRun(answer)
    monkeypatch.setattr(subprocess, "run", run)
    return run


@pytest.fixture
def host_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A container-style host tree: every translated path lands under it."""
    return tmp_path


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class FakeServices:
    def __init__(self, enabled):
        self._enabled = enabled

    def enabled(self, unit):
        return self._enabled


class FakePorts:
    def __init__(self, listening=0, established=0):
        self._listening, self._established = listening, established

    def listening(self, port):
        return self._listening

    def established(self, port):
        return self._established


class FakeProcesses:
    def running(self, name):
        return 0


# ---- psutil-backed collectors -------------------------------------------


class WindowsProcess:
    """A psutil.Process without ``uids`` and ``num_fds``, as on Windows."""

    def pid(self) -> int:
        return 0

    def name(self) -> str:
        return ""


class RecordingProcessIter:
    def __init__(self) -> None:
        self.asked: list[list[str]] = []

    def __call__(self, attrs: list[str], ad_value: None = None) -> list[SimpleNamespace]:
        self.asked.append(attrs)
        return []


class TestProcessTableAttrs:
    def test_attrs_psutil_lacks_are_not_requested(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Regression: asking Windows psutil for uids or num_fds raised
        ValueError and failed the processes collector every cycle."""
        recorder = RecordingProcessIter()
        monkeypatch.setattr(psutil, "Process", WindowsProcess)
        monkeypatch.setattr(psutil, "process_iter", recorder)
        list(SystemMetrics().process_table(["pid", "uids", "name", "num_fds"]))
        assert recorder.asked == [["pid", "name"]]


class TestProcessCollector:
    def test_row_per_process_with_uid_and_rss(self, monkeypatch: pytest.MonkeyPatch) -> None:
        info = {
            "pid": 7,
            "ppid": 1,
            "name": "sshd",
            "exe": "/usr/sbin/sshd",
            "cmdline": ["sshd", "-D"],
            "username": "root",
            "uids": (0, 0, 0),
            "status": "sleeping",
            "create_time": 1.5,
            "cpu_percent": 0.1,
            "memory_info": SimpleNamespace(rss=4096),
            "num_fds": 5,
            "num_threads": 1,
        }
        bare = {"pid": 8, "memory_info": None, "uids": None, "cmdline": None}
        monkeypatch.setattr(
            psutil,
            "process_iter",
            lambda attrs, ad_value=None: [
                SimpleNamespace(info=info),
                SimpleNamespace(info=bare),
            ],
        )
        full, empty = list(ProcessCollector(SystemMetrics()).collect())
        assert full["uid"] == 0
        assert full["memory_rss"] == 4096
        assert full["cmdline_json"] == '["sshd", "-D"]'
        assert empty["uid"] is None
        assert empty["memory_rss"] is None
        assert empty["cmdline_json"] == "[]"


def _conn(status, pid, port=22, raddr=None):
    return SimpleNamespace(
        status=status,
        pid=pid,
        family=SimpleNamespace(name="AF_INET"),
        type=SimpleNamespace(name="SOCK_STREAM"),
        laddr=SimpleNamespace(ip="0.0.0.0", port=port),
        raddr=raddr,
    )


class TestListeningPortsCollector:
    def test_only_listeners_named_once_per_pid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        conns = [
            _conn(psutil.CONN_LISTEN, 10, 22),
            _conn(psutil.CONN_LISTEN, 10, 2222),
            _conn(psutil.CONN_ESTABLISHED, 11, 5000),
            _conn(psutil.CONN_LISTEN, 12, 80),
            _conn(psutil.CONN_LISTEN, None, 53),
        ]
        looked_up = []

        def process(pid):
            looked_up.append(pid)
            if pid == 12:
                raise psutil.AccessDenied(pid)
            return SimpleNamespace(name=lambda: "sshd")

        monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": conns)
        monkeypatch.setattr(psutil, "Process", process)
        rows = list(ListeningPortsCollector(PsutilConnections()).collect())
        assert [(r["laddr_port"], r["process_name"]) for r in rows] == [
            (22, "sshd"),
            (2222, "sshd"),
            (80, None),
            (53, None),
        ]
        assert looked_up == [10, 12]


class _OwnTableProcess:
    """A process whose own socket table is readable, or denied like a
    process owned by another user."""

    def __init__(self, pid: int, sockets: list[SimpleNamespace] | None) -> None:
        self.pid = pid
        self.sockets = sockets

    def net_connections(self, kind: str) -> list[SimpleNamespace]:
        if self.sockets is None:
            raise psutil.AccessDenied(self.pid)
        return self.sockets


class _UnprivilegedHost:
    """macOS without root: the system-wide table raises, each process's own
    table is readable only for processes of the same user."""

    USER_PID = 501
    ROOT_PID = 1
    APP_PORT = 8765
    CLIENT_PORT = 50000
    SSH_PORT = 22

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.monkeypatch = monkeypatch

    def running(self, processes: list[_OwnTableProcess]) -> None:
        def denied(kind: str = "inet") -> list[SimpleNamespace]:
            raise psutil.AccessDenied()

        self.monkeypatch.setattr(psutil, "net_connections", denied)
        self.monkeypatch.setattr(psutil, "process_iter", lambda: iter(processes))
        self.monkeypatch.setattr(
            psutil, "Process", lambda pid: SimpleNamespace(name=lambda: "avai")
        )

    def socket(self, status: str, port: int) -> SimpleNamespace:
        """A per-process socket entry: psutil leaves the pid off these."""
        entry = _conn(status, None, port)
        del entry.pid
        return entry


class TestUnprivilegedConnectionTable:
    @pytest.fixture
    def host(self, monkeypatch: pytest.MonkeyPatch) -> _UnprivilegedHost:
        return _UnprivilegedHost(monkeypatch)

    def test_listening_ports_reads_each_readable_process(
        self, host: _UnprivilegedHost
    ) -> None:
        sockets = [
            host.socket(psutil.CONN_LISTEN, host.APP_PORT),
            host.socket(psutil.CONN_ESTABLISHED, host.CLIENT_PORT),
        ]
        host.running(
            [
                _OwnTableProcess(host.USER_PID, sockets),
                _OwnTableProcess(host.ROOT_PID, None),
            ]
        )

        rows = list(ListeningPortsCollector(PsutilConnections()).collect())

        found = [(row["pid"], row["process_name"], row["laddr_port"]) for row in rows]
        assert found == [(host.USER_PID, "avai", host.APP_PORT)]

    def test_port_posture_stays_unknown_without_the_full_table(
        self, host: _UnprivilegedHost
    ) -> None:
        # A root-owned sshd is missing from the partial view, so "not
        # listening on 22" would be a false answer.
        listener = host.socket(psutil.CONN_LISTEN, host.SSH_PORT)
        host.running([_OwnTableProcess(host.USER_PID, [listener])])

        inspector = PsutilPortInspector(PsutilConnections())

        assert inspector.listening(host.SSH_PORT) is None


class TestProcessConnectionResolver:
    def test_no_readable_process_gives_an_empty_map(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        host = _UnprivilegedHost(monkeypatch)
        host.running([_OwnTableProcess(host.ROOT_PID, None)])

        assert ProcessConnectionResolver(PsutilConnections()).snapshot() == {}

    def test_vanished_process_is_labelled_by_pid_and_first_owner_wins(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        peer = SimpleNamespace(ip="8.8.8.8", port=443)
        conns = [
            _conn("ESTABLISHED", 40, raddr=peer),
            _conn("ESTABLISHED", 41, raddr=peer),
        ]

        def gone(pid):
            raise psutil.NoSuchProcess(pid)

        monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": conns)
        monkeypatch.setattr(psutil, "Process", gone)
        assert ProcessConnectionResolver(PsutilConnections()).snapshot() == {
            ("8.8.8.8", 443): ("pid 40", 40)
        }


class TestNetworkInterfacesCollector:
    def test_joins_addresses_stats_and_counters_by_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        addr = SimpleNamespace(
            family=SimpleNamespace(name="AF_INET"),
            address="10.0.0.5",
            netmask="255.255.255.0",
            broadcast=None,
        )
        counters = SimpleNamespace(
            bytes_sent=1,
            bytes_recv=2,
            packets_sent=3,
            packets_recv=4,
            errin=0,
            errout=0,
            dropin=0,
            dropout=0,
        )
        monkeypatch.setattr(
            psutil, "net_if_addrs", lambda: {"en0": [addr], "utun9": []}
        )
        monkeypatch.setattr(
            psutil,
            "net_if_stats",
            lambda: {"en0": SimpleNamespace(isup=True, speed=1000, mtu=1500)},
        )
        monkeypatch.setattr(
            psutil, "net_io_counters", lambda pernic=True: {"en0": counters}
        )
        en0, utun = list(NetworkInterfacesCollector(SystemMetrics()).collect())
        assert (en0["is_up"], en0["mtu"], en0["bytes_recv"]) == (1, 1500, 2)
        assert json.loads(en0["addresses_json"])[0]["address"] == "10.0.0.5"
        assert (utun["is_up"], utun["bytes_sent"], utun["addresses_json"]) == (
            None,
            None,
            "[]",
        )


class TestMountsCollector:
    def test_row_per_partition(self, monkeypatch: pytest.MonkeyPatch) -> None:
        part = SimpleNamespace(
            device="/dev/disk1s1", mountpoint="/", fstype="apfs", opts="rw"
        )
        monkeypatch.setattr(psutil, "disk_partitions", lambda all=True: [part])
        (row,) = MountsCollector(
            DiskMetrics(logging.getLogger("test"), HostPaths(""))
        ).collect()
        assert (row["device"], row["mountpoint"]) == ("/dev/disk1s1", "/")
        assert json.loads(row["raw_json"])["maxfile"] is None

    def test_access_denied_yields_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def denied(all=True):
            raise psutil.AccessDenied()

        monkeypatch.setattr(psutil, "disk_partitions", denied)
        disks = DiskMetrics(logging.getLogger("test"), HostPaths(""))
        assert list(MountsCollector(disks).collect()) == []


# ---- tcpdump capture ----------------------------------------------------


class TestTcpdumpCapture:
    def flows(self, iface_args: tuple[str, ...] = ()) -> NetworkFlowsCollector:
        resolver = ProcessConnectionResolver(PsutilConnections())
        return NetworkFlowsCollector(
            TcpdumpCapture(
                CommandRunner(), iface_args, FrozenClock("2026-01-01T00:00:00+00:00")
            ),
            resolver,
        )

    def dns(self) -> DnsQueriesCollector:
        resolver = ProcessConnectionResolver(PsutilConnections())
        return DnsQueriesCollector(
            TcpdumpCapture(
                CommandRunner(), (), FrozenClock("2026-01-01T00:00:00+00:00")
            ),
            resolver,
        )

    def test_flows_capture_needs_tcpdump(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch)
        with pytest.raises(RuntimeError, match="tcpdump not found"):
            self.flows().capture()

    def test_flows_capture_reads_banner_iface_and_passes_iface_args(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "tcpdump")
        run = _fake_run(
            monkeypatch,
            lambda cmd: (
                "IP 1.1.1.1.5 > 2.2.2.2.443: tcp 10\n",
                0,
                "listening on en0, link",
            ),
        )
        stdout, iface, captured_at = self.flows(("-k", "I")).capture()
        assert iface == "en0"
        assert captured_at == "2026-01-01T00:00:00+00:00"
        assert stdout.startswith("IP 1.1.1.1.5")
        assert run.calls[0][:7] == ["tcpdump", "-n", "-q", "-l", "-t", "-c", "2000"]
        assert run.calls[0][7:] == ["-k", "I", "tcp", "or", "udp"]

    def test_flows_capture_keeps_partial_output_on_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "tcpdump")
        _fake_run(
            monkeypatch,
            lambda cmd: subprocess.TimeoutExpired(
                cmd, 8, output=b"partial", stderr=b"listening on pktap, link"
            ),
        )
        assert self.flows().capture() == ("partial", None, "2026-01-01T00:00:00+00:00")

    def test_dns_capture_filters_port_53_and_keeps_partial_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "tcpdump")
        run = _fake_run(
            monkeypatch,
            lambda cmd: subprocess.TimeoutExpired(
                cmd, 8, output=None, stderr="listening on eth0, link"
            ),
        )
        assert self.dns().capture() == ("", "eth0", "2026-01-01T00:00:00+00:00")
        assert run.calls[0][-7:] == ["udp", "port", "53", "or", "tcp", "port", "53"]

    def test_dns_capture_needs_tcpdump(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch)
        with pytest.raises(RuntimeError, match="tcpdump not found"):
            self.dns().capture()


class _FakeCapture:
    """A capture that hands back no packets."""

    def record(
        self, flags: list[str], bpf_filter: list[str], timeout: int
    ) -> CapturedPackets:
        return CapturedPackets("", None, "2026-01-01T00:00:00+00:00")


class _FakeResolver:
    def __init__(self, mapping):
        self._mapping = mapping

    def snapshot(self):
        return self._mapping


class TestDnsDoh:
    def test_connection_to_a_doh_resolver_is_reported_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        c = DnsQueriesCollector(
            _FakeCapture(),
            _FakeResolver(
                {
                    ("1.1.1.1", 443): ("firefox", 9),
                    ("1.1.1.1", 80): ("curl", 10),
                    ("5.5.5.5", 443): ("curl", 11),
                }
            ),
        )
        (row,) = c.collect()
        assert (row["qname"], row["qtype"], row["server_ip"], row["process"]) == (
            "Cloudflare",
            "DoH",
            "1.1.1.1",
            "firefox",
        )


# ---- macOS system_profiler collectors -----------------------------------


def _profiler(monkeypatch: pytest.MonkeyPatch, payload: dict) -> FakeRun:
    return _fake_run(monkeypatch, lambda cmd: (json.dumps(payload), 0, ""))


class TestSystemProfilerCollectors:
    def test_usb_walks_nested_items_inheriting_location(self, monkeypatch: pytest.MonkeyPatch) -> None:
        run = _profiler(
            monkeypatch,
            {
                "SPUSBDataType": [
                    {
                        "_name": "hub",
                        "location_id": "0x14",
                        "_items": [{"_name": "YubiKey", "vendor_id": "0x1050"}],
                    }
                ]
            },
        )
        hub, key = UsbDevicesCollector(CommandRunner()).collect()
        assert run.calls[0] == ["system_profiler", "-json", "SPUSBDataType"]
        assert (key["name"], key["location_id"]) == ("YubiKey", "0x14")
        assert "_items" not in json.loads(hub["raw_json"])

    def test_bluetooth_flags_connected_and_paired_groups(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _profiler(
            monkeypatch,
            {
                "SPBluetoothDataType": [
                    {
                        "device_connected": [
                            {
                                "AirPods": {
                                    "device_address": "AA",
                                    "device_minorType": "Headphones",
                                }
                            }
                        ],
                        "devices_list": [{"Mouse": {"device_address": "BB"}}, "junk"],
                    }
                ]
            },
        )
        rows = list(BluetoothCollector(CommandRunner()).collect())
        assert [(r["name"], r["connected"], r["paired"]) for r in rows] == [
            ("AirPods", 1, 1),
            ("Mouse", 0, 0),
        ]

    def test_wifi_reads_current_network(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _profiler(
            monkeypatch,
            {
                "SPAirPortDataType": [
                    {
                        "spairport_airport_interfaces": [
                            {
                                "_name": "en0",
                                "spairport_current_network_information": {
                                    "_name": "home",
                                    "spairport_network_channel": 36,
                                    "spairport_security_mode": "wpa3",
                                },
                            },
                            {"_name": "awdl0"},
                        ]
                    }
                ]
            },
        )
        en0, awdl = WifiCollector(CommandRunner()).collect()
        assert (en0["ssid"], en0["channel"], en0["security"]) == ("home", "36", "wpa3")
        assert (awdl["ssid"], awdl["channel"]) == (None, None)

    def test_mdm_profiles_walk_nested_groups(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _profiler(
            monkeypatch,
            {
                "SPConfigurationProfileDataType": [
                    {
                        "_name": "group",
                        "_items": [
                            {
                                "_name": "Corp VPN",
                                "spconfigprofile_profile_identifier": "com.corp.vpn",
                                "spconfigprofile_profile_scope": "System",
                            }
                        ],
                    }
                ]
            },
        )
        (row,) = MdmProfilesCollector(CommandRunner()).collect()
        assert (row["identifier"], row["display_name"], row["profile_scope"]) == (
            "com.corp.vpn",
            "Corp VPN",
            "System",
        )

    def test_mdm_profiles_command_failure_yields_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_run(monkeypatch, lambda cmd: ("", 1, "boom"))
        assert list(MdmProfilesCollector(CommandRunner()).collect()) == []

    def test_kernel_extensions_keep_listed_fields_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _profiler(
            monkeypatch,
            {
                "SPExtensionsDataType": [
                    {
                        "_name": "Foo",
                        "spext_bundleid": "com.foo.kext",
                        "spext_signed_by": "Developer ID",
                        "spext_architectures": ["x86_64"],
                    },
                    "junk",
                ]
            },
        )
        (row,) = KernelExtensionsCollector(CommandRunner()).collect()
        assert (row["bundle_id"], row["signing_id"], row["team_id"]) == (
            "com.foo.kext",
            "Developer ID",
            None,
        )
        assert "spext_architectures" not in json.loads(row["raw_json"])

    def test_kernel_extensions_non_dict_output_yields_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_run(monkeypatch, lambda cmd: ("[]", 0, ""))
        assert list(KernelExtensionsCollector(CommandRunner()).collect()) == []


class TestMacSystemIntegrity:
    @pytest.mark.parametrize(
        "spctl,expected",
        [
            ("assessments enabled\n", 1),
            ("assessments disabled\n", 0),
            ("???", None),
        ],
    )
    def test_gatekeeper_state_from_spctl_text(self, monkeypatch: pytest.MonkeyPatch, spctl, expected) -> None:
        def answer(cmd):
            if cmd[0] == "spctl":
                return (spctl, 0, "")
            return ("", 0, "")  # fdesetup isactive: exit 0 means on

        _fake_run(monkeypatch, answer)
        monkeypatch.setattr(HostPaths, "read_plist", staticmethod(lambda p: None))
        probes = ServiceProbes(FakeServices(0), FakePorts(), FakeProcesses())
        col = SystemIntegrityCollector(HostIo(CommandRunner(), HostPaths("")), probes)
        (row,) = col.collect()
        assert row["gatekeeper_assessments_enabled"] == expected
        assert row["filevault_active"] == 1
        assert row["firewall_stealth"] is None

    def test_missing_tools_read_as_unknown(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_run(monkeypatch, lambda cmd: FileNotFoundError(cmd[0]))
        monkeypatch.setattr(
            HostPaths,
            "read_plist",
            staticmethod(lambda p: {"globalstate": 1, "stealthenabled": True}),
        )
        probes = ServiceProbes(FakeServices(0), FakePorts(), FakeProcesses())
        col = SystemIntegrityCollector(HostIo(CommandRunner(), HostPaths("")), probes)
        (row,) = col.collect()
        assert row["filevault_active"] is None
        assert row["gatekeeper_assessments_enabled"] is None
        assert (row["firewall_global_state"], row["firewall_stealth"]) == (1, 1)


# ---- macOS file-backed collectors ---------------------------------------


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def _plist(path: Path, data: dict) -> Path:
    import plistlib

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(data))
    return path


@_posix_only
class TestMacFileCollectors:
    def test_user_launch_agent_row(self, home) -> None:
        agent = _plist(
            home / "Library" / "LaunchAgents" / "com.evil.plist",
            {
                "Label": "com.evil",
                "ProgramArguments": ["/tmp/x", "-q"],
                "RunAtLoad": True,
                "StartCalendarInterval": {"Hour": 3},
            },
        )
        _write(home / "Library" / "LaunchAgents" / "broken.plist", "not a plist")
        rows = [
            r
            for r in LaunchItemsCollector(HostPaths("")).collect()
            if r["path"].startswith(str(home))
        ]
        assert [r["path"] for r in rows] == [str(agent)]
        (row,) = rows
        assert (row["label"], row["run_at_load"], row["keep_alive"]) == (
            "com.evil",
            1,
            0,
        )
        assert json.loads(row["start_calendar_interval_json"]) == {"Hour": 3}
        assert row["sha256"] and len(row["sha256"]) == 64

    def test_quarantine_events_renamed_columns(self, home) -> None:
        db = (
            home
            / "Library"
            / "Preferences"
            / "com.apple.LaunchServices.QuarantineEventsV2"
        )
        db.parent.mkdir(parents=True)
        con = sqlite3.connect(db)
        con.execute(
            "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT,"
            " LSQuarantineTimeStamp REAL, LSQuarantineAgentBundleIdentifier TEXT,"
            " LSQuarantineAgentName TEXT, LSQuarantineOriginURLString TEXT,"
            " LSQuarantineDataURLString TEXT, LSQuarantineSenderName TEXT,"
            " LSQuarantineTypeNumber INTEGER)"
        )
        con.execute(
            "INSERT INTO LSQuarantineEvent VALUES"
            " ('E1', 1.0, 'com.google.Chrome', 'Chrome', 'https://x', 'https://x/a.dmg', NULL, 0)"
        )
        con.commit()
        con.close()
        (row,) = QuarantineCollector().collect()
        assert (row["event_id"], row["agent_name"], row["data_url"]) == (
            "E1",
            "Chrome",
            "https://x/a.dmg",
        )

    def test_quarantine_without_db_yields_nothing(self, home) -> None:
        assert list(QuarantineCollector().collect()) == []

    def test_user_application_row(self, home) -> None:
        _plist(
            home / "Applications" / "Tool.app" / "Contents" / "Info.plist",
            {
                "CFBundleIdentifier": "com.tool",
                "CFBundleDisplayName": "Tool",
                "CFBundleShortVersionString": "1.2",
            },
        )
        (row,) = [
            r
            for r in InstalledAppsCollector(HostPaths("")).collect()
            if r["path"].startswith(str(home))
        ]
        assert (row["bundle_id"], row["name"], row["version"]) == (
            "com.tool",
            "Tool",
            "1.2",
        )

    def test_system_extensions_from_db_plist(self, monkeypatch: pytest.MonkeyPatch) -> None:
        db = {
            "extensions": [
                {
                    "identifier": "com.vpn.ext",
                    "teamID": "ABC123",
                    "bundleVersion": {"CFBundleVersion": "7"},
                    "categories": ["com.apple.system_extension.network_extension"],
                    "state": "activated_enabled",
                },
                "junk",
            ]
        }
        monkeypatch.setattr(HostPaths, "read_plist", staticmethod(lambda p: db))
        (row,) = SystemExtensionsCollector(HostPaths("")).collect()
        assert (row["bundle_id"], row["version"], row["state"]) == (
            "com.vpn.ext",
            "7",
            "activated_enabled",
        )
        assert row["categories"] == "com.apple.system_extension.network_extension"

    def test_system_extensions_without_db_yields_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(HostPaths, "read_plist", staticmethod(lambda p: None))
        assert list(SystemExtensionsCollector(HostPaths("")).collect()) == []


class _Reader:
    def read(self, base, browser):
        yield {"browser": str(browser), "base": str(base)}


class TestBrowserExtensionsCollector:
    def test_reads_each_existing_profile_root_with_its_reader(self, tmp_path: Path) -> None:
        present = tmp_path / "chrome"
        present.mkdir()
        col = BrowserExtensionsCollector(
            ExtensionReaders(_Reader()),
            {Browser.CHROME: [str(present), str(tmp_path / "absent")]},
        )
        assert list(col.collect()) == [
            {"browser": str(Browser.CHROME), "base": str(present)}
        ]


class TestFileIntegrityCollector:
    def test_present_and_missing_files(self, tmp_path: Path) -> None:
        present = _write(tmp_path / "sudoers", "root ALL=(ALL) ALL\n")
        missing = tmp_path / "gone"
        rows = list(
            FileIntegrityCollector(
                HostPaths(""), [str(present), str(missing)]
            ).collect()
        )
        assert [(r["path"], r["exists_flag"]) for r in rows] == [
            (str(present), 1),
            (str(missing), 0),
        ]
        assert rows[0]["size"] == present.stat().st_size
        assert rows[1]["sha256"] is None


# ---- filesystem-layout collectors ---------------------------------------


class _Fs:
    def __init__(self, tmp_path: Path):
        self.root = tmp_path

    def privileged_bin_dirs(self):
        return [self.root / "bin", self.root / "no-such-dir"]

    def home_dirs(self):
        return [self.root / "home" / "alice"]

    def hosts_file(self):
        return self.root / "hosts"

    def sudoers_file(self):
        return self.root / "sudoers"

    def sudoers_dir(self):
        return self.root / "sudoers.d"


class _Accounts:
    def privileged_group_members(self):
        yield {
            "kind": "group",
            "subject": "alice",
            "detail": "admin",
            "source_path": "g",
        }

    def uid0_accounts(self):
        return []


@_posix_only
class TestLayoutCollectors:
    def test_setuid_and_setgid_files_only(self, tmp_path: Path) -> None:
        suid = _write(tmp_path / "bin" / "passwd", "x")
        suid.chmod(0o4755)
        _write(tmp_path / "bin" / "ls", "x").chmod(0o755)
        (row,) = SetuidFilesCollector(_Fs(tmp_path)).collect()
        assert (row["path"], row["setuid"], row["setgid"]) == (str(suid), 1, 0)
        assert json.loads(row["raw_json"])["mode"] == oct(row["mode"])

    def test_authorized_keys_from_both_files(self, tmp_path: Path) -> None:
        ssh = tmp_path / "home" / "alice" / ".ssh"
        _write(ssh / "authorized_keys", "ssh-ed25519 AAAAC3Nza alice@laptop\n")
        _write(ssh / "authorized_keys2", 'from="10.0.0.1" ssh-rsa AAAAB3Nza\n')
        rows = list(SshAuthorizedKeysCollector(_Fs(tmp_path)).collect())
        assert [(r["owner"], r["key_type"], r["options"]) for r in rows] == [
            ("alice", "ssh-ed25519", None),
            ("alice", "ssh-rsa", 'from="10.0.0.1"'),
        ]

    def test_hosts_file_rows_and_missing_file(self, tmp_path: Path) -> None:
        fs = _Fs(tmp_path)
        assert list(HostsFileCollector(fs=fs).collect()) == []
        _write(tmp_path / "hosts", "127.0.0.1 localhost\n6.6.6.6 bank.com\n")
        rows = list(HostsFileCollector(fs=fs).collect())
        assert [r["hostnames"] for r in rows] == ["localhost", "bank.com"]

    def test_sudoers_file_and_drop_ins_then_accounts(self, tmp_path: Path) -> None:
        _write(tmp_path / "sudoers", "Defaults env_reset\nroot ALL=(ALL) ALL\n")
        _write(tmp_path / "sudoers.d" / "10-deploy", "deploy ALL=NOPASSWD: ALL\n")
        rows = list(
            PrivilegeConfigCollector(fs=_Fs(tmp_path), accounts=_Accounts()).collect()
        )
        assert [(r["kind"], r["subject"]) for r in rows] == [
            ("sudoers", "root"),
            ("sudoers", "deploy"),
            ("group", "alice"),
        ]


# ---- Linux collectors under HOST_PREFIX ---------------------------------


@_posix_only
class TestLinuxDevices:
    def test_usb_devices_skip_interfaces_and_empty_hubs(self, host_root) -> None:
        devices = host_root / "sys" / "bus" / "usb" / "devices"
        _write(devices / "1-1" / "idVendor", "1050\n")
        _write(devices / "1-1" / "product", "YubiKey\n")
        _write(devices / "1-1:1.0" / "idVendor", "1050\n")
        (devices / "usb1").mkdir()
        (row,) = LinuxUsbDevicesCollector(HostPaths(str(host_root))).collect()
        assert (row["name"], row["vendor_id"], row["location_id"]) == (
            "YubiKey",
            "1050",
            "1-1",
        )

    def test_usb_without_sysfs_yields_nothing(self, host_root) -> None:
        assert list(LinuxUsbDevicesCollector(HostPaths(str(host_root))).collect()) == []

    def test_bluetooth_paired_devices_from_bluez_info(self, host_root) -> None:
        dev = host_root / "var" / "lib" / "bluetooth" / "AA_BB" / "11_22_33"
        _write(dev / "info", "[General]\nName=Keyboard\nClass=0x000540\n")
        (dev.parent / "no_info_dev").mkdir()
        (row,) = LinuxBluetoothCollector(HostPaths(str(host_root))).collect()
        assert (row["name"], row["address"], row["paired"], row["connected"]) == (
            "Keyboard",
            "11:22:33",
            1,
            0,
        )

    def _wifi(self, host_root: Path) -> LinuxWifiCollector:
        return LinuxWifiCollector(HostIo(CommandRunner(), HostPaths(str(host_root))))

    def test_wifi_reads_iw_link(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        net = host_root / "sys" / "class" / "net"
        (net / "wlan0" / "wireless").mkdir(parents=True)
        (net / "eth0").mkdir()
        _on_path(monkeypatch, "iw")
        _fake_run(
            monkeypatch,
            lambda cmd: (
                "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: home\n\tfreq: 5180\n",
                0,
                "",
            ),
        )
        (row,) = self._wifi(host_root).collect()
        assert (row["interface"], row["ssid"], row["bssid"], row["channel"]) == (
            "wlan0",
            "home",
            "aa:bb:cc:dd:ee:ff",
            "5180",
        )

    def test_wifi_without_iw_still_lists_the_interface(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        (host_root / "sys" / "class" / "net" / "wlan0" / "wireless").mkdir(parents=True)
        _on_path(monkeypatch)
        (row,) = self._wifi(host_root).collect()
        assert (row["interface"], row["ssid"], row["raw_json"]) == ("wlan0", None, "{}")

    def test_wifi_not_connected_and_failed_iw(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        (host_root / "sys" / "class" / "net" / "wlan0" / "wireless").mkdir(parents=True)
        _on_path(monkeypatch, "iw")
        _fake_run(monkeypatch, lambda cmd: ("Not connected.\n", 0, ""))
        (row,) = self._wifi(host_root).collect()
        assert json.loads(row["raw_json"]) == {"connected": "no"}
        _fake_run(monkeypatch, lambda cmd: ("", 1, "nl80211 not found"))
        (row,) = self._wifi(host_root).collect()
        assert row["raw_json"] == "{}"


@_posix_only
class TestLinuxInstalledApps:
    DPKG = (
        "installed\tcurl\t8.5\tamd64\tcommand line tool\n"
        "config-files\told\t1.0\tamd64\tgone\n"
        "short\tline\n"
    )

    def test_installed_dpkg_packages_and_desktop_entries(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "dpkg-query")
        run = _fake_run(monkeypatch, lambda cmd: (self.DPKG, 0, ""))
        (host_root / "var" / "lib" / "dpkg").mkdir(parents=True)
        _write(
            host_root / "usr" / "share" / "applications" / "code.desktop",
            "[Desktop Entry]\nName=Code\nExec=code %F\nNoDisplay=true\n",
        )
        _write(
            host_root / "usr" / "share" / "applications" / "bad.desktop",
            "[Other]\nName=x\n",
        )
        rows = list(
            LinuxInstalledAppsCollector.create(
                HostIo(CommandRunner(), HostPaths(str(host_root)))
            ).collect()
        )
        assert [(r["path"], r["name"]) for r in rows] == [
            ("dpkg:curl", "curl"),
            (str(host_root / "usr/share/applications/code.desktop"), "Code"),
        ]
        assert json.loads(rows[1]["raw_json"])["no_display"] is True
        assert run.calls[0][:3] == [
            "dpkg-query",
            "--admindir",
            str(host_root / "var/lib/dpkg"),
        ]

    def test_dpkg_failure_yields_no_package_rows(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "dpkg-query")
        _fake_run(monkeypatch, lambda cmd: (self.DPKG, 2, ""))
        assert (
            list(
                LinuxInstalledAppsCollector.create(
                    HostIo(CommandRunner(), HostPaths(str(host_root)))
                ).collect()
            )
            == []
        )

    def test_dpkg_timeout_yields_no_package_rows(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "dpkg-query")
        _fake_run(monkeypatch, lambda cmd: subprocess.TimeoutExpired(cmd, 30))
        assert (
            list(
                LinuxInstalledAppsCollector.create(
                    HostIo(CommandRunner(), HostPaths(str(host_root)))
                ).collect()
            )
            == []
        )


@_posix_only
class TestLinuxSystemIntegrity:
    def _collect(self, prefix: str, **kw):
        probes = ServiceProbes(FakeServices(0), FakePorts(**kw), FakeProcesses())
        io = HostIo(CommandRunner(), HostPaths(prefix))
        col = LinuxSystemIntegrityCollector(LinuxSecurityPosture(io), probes)
        (row,) = col.collect()
        return row, json.loads(row["raw_json"])

    def test_hardened_host(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        _write(host_root / "sys/fs/selinux/enforce", "1\n")
        _write(host_root / "sys/module/apparmor/parameters/enabled", "Y\n")
        _write(host_root / "etc/ufw/ufw.conf", '# comment\nENABLED="yes"\n')
        _on_path(monkeypatch, "dmsetup")

        def answer(cmd):
            if cmd[0] == "dmsetup":
                return ("luks-root\t(253:0)\n", 0, "")
            active = cmd[-1] in ("firewalld", "xrdp")
            return ("active\n" if active else "inactive\n", 0 if active else 3, "")

        _fake_run(monkeypatch, answer)
        row, raw = self._collect(str(host_root))
        assert (raw["selinux"], raw["apparmor"], raw["ufw_active"]) == (
            "Enforcing",
            {"enabled": True},
            True,
        )
        assert raw["firewalld_active"] is True
        assert raw["luks_mappings"] == 1
        assert row["filevault_active"] == 1
        assert row["firewall_global_state"] == 1
        assert row["gatekeeper_assessments_enabled"] == 1
        assert row["screen_sharing_enabled"] == 1

    def test_bare_host(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        _write(host_root / "sys/fs/selinux/enforce", "0\n")
        _write(host_root / "etc/ufw/ufw.conf", "ENABLED=no\n")
        _on_path(monkeypatch, "dmsetup")

        def answer(cmd):
            if cmd[0] == "dmsetup":
                return ("No devices found\n", 0, "")
            return FileNotFoundError(cmd[0])

        _fake_run(monkeypatch, answer)
        row, raw = self._collect(str(host_root))
        assert (raw["selinux"], raw["apparmor"], raw["ufw_active"]) == (
            "Permissive",
            {"enabled": False},
            False,
        )
        assert raw["luks_mappings"] == 0
        assert row["gatekeeper_assessments_enabled"] == 0
        assert row["screen_sharing_enabled"] == 0

    def test_vnc_port_listening_counts_as_enabled(self, host_root, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch)
        _fake_run(monkeypatch, lambda cmd: subprocess.TimeoutExpired(cmd, 5))
        row, raw = self._collect(str(host_root), listening=1, established=1)
        assert raw["selinux"] is None
        assert row["screen_sharing_enabled"] == 1
        assert raw["services"]["screen_sharing"] == {"enabled": 1, "active": 1}
        assert row["filevault_active"] == 0


@_posix_only
class TestLinuxStreamCommands:
    def test_auth_events_fall_back_to_the_runtime_journal(self, host_root) -> None:
        (host_root / "run" / "log" / "journal").mkdir(parents=True)
        cmd = LinuxAuthEventsCollector(HostJournal(HostPaths(str(host_root)))).command()
        assert "--priority=info" in cmd
        i = cmd.index("--directory")
        assert cmd[i + 1] == str(host_root / "run/log/journal")
        assert cmd.count("+") == len(LinuxAuthEventsCollector.MATCH_GROUPS) - 1

    def test_process_exec_reads_the_host_journal(self, host_root) -> None:
        (host_root / "var" / "log" / "journal").mkdir(parents=True)
        cmd = LinuxProcessExecCollector(
            HostJournal(HostPaths(str(host_root)))
        ).command()
        assert cmd[-3:] == ["_AUDIT_TYPE_NAME=EXECVE", "+", "_AUDIT_TYPE_NAME=SYSCALL"]
        assert cmd[cmd.index("--directory") + 1] == str(host_root / "var/log/journal")


class TestLogTailJournald:
    def test_journal_lines_become_rows(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _on_path(monkeypatch, "journalctl")
        lines = "\n".join(
            [
                json.dumps(
                    {
                        "MESSAGE": "Accepted key",
                        "_SYSTEMD_UNIT": "ssh.service",
                        "PRIORITY": "6",
                        "_PID": "42",
                        "__REALTIME_TIMESTAMP": "1700000000000000",
                    }
                ),
                "not json",
                json.dumps({"MESSAGE": [104, 105], "_COMM": "kernel", "_PID": "x"}),
            ]
        )
        run = _fake_run(monkeypatch, lambda cmd: (lines, 1, ""))
        rows = list(
            JournalReader(
                HostIo(CommandRunner(), HostPaths("")), logging.getLogger("test")
            ).rows()
        )
        assert [(r["unit"], r["message"], r["pid"]) for r in rows] == [
            ("ssh.service", "Accepted key", 42),
            ("kernel", "hi", None),
        ]
        assert rows[0]["level"] == "info"
        assert run.calls[0][:5] == ["journalctl", "-o", "json", "--no-pager", "-n"]

    def test_journal_timeout_is_logged_and_skipped(self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
        _on_path(monkeypatch, "journalctl")
        _fake_run(monkeypatch, lambda cmd: subprocess.TimeoutExpired(cmd, 10))
        journal = JournalReader(
            HostIo(CommandRunner(), HostPaths("")), logging.getLogger("avai.test")
        )
        assert list(journal.rows()) == []
        assert "journalctl read failed" in caplog.text

    def test_tail_drops_the_partial_first_line_of_a_big_file(self, tmp_path: Path) -> None:
        big = tmp_path / "syslog"
        big.write_text("x" * (TAIL_BYTES + 10) + "\nlast line\n")
        rows = list(LogFileTail(HostPaths("").translate(str(big))).rows())
        assert [r["message"] for r in rows] == ["last line"]
