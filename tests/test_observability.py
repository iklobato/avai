"""Tests for Sentry initialization in :mod:`avai.observability`.

Reporting is ON by default (bundled DSN) so failures users hit are visible
centrally; AVAI_TELEMETRY=0 or an empty SENTRY_DSN opts out. When on, PII is
off and LOG.warning-and-above is promoted to issues.
"""

from __future__ import annotations

import logging
from unittest.mock import patch

import pytest

from avai import __version__
import os

from avai.observability import SentryReporting

_DEFAULT_DSN = SentryReporting.DEFAULT_DSN


def _clear_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SENTRY_DSN", raising=False)
    monkeypatch.delenv("AVAI_TELEMETRY", raising=False)


class TestInitSentry:
    def test_default_initializes_with_bundled_dsn(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_env(monkeypatch)
        with patch("sentry_sdk.init") as init:
            assert SentryReporting(os.environ).init() is True
        init.assert_called_once()
        kwargs = init.call_args.kwargs
        assert kwargs["dsn"] == _DEFAULT_DSN
        assert kwargs["release"] == f"avai@{__version__}"
        assert "send_default_pii" not in kwargs

    def test_real_init_accepts_every_option_we_pass(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression guard: sentry-sdk 3 dropped send_default_pii, and the
        mocked tests above could not see an option the real SDK rejects."""
        import sentry_sdk

        _clear_env(monkeypatch)
        monkeypatch.setenv("SENTRY_DSN", "https://key@o0.ingest.invalid/1")
        try:
            assert SentryReporting(os.environ).init() is True
        finally:
            sentry_sdk.get_client().close(timeout=0)

    def test_warning_level_promoted_to_issues(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_env(monkeypatch)
        with patch("sentry_sdk.init") as init:
            SentryReporting(os.environ).init()
        from sentry_sdk.integrations.logging import LoggingIntegration

        integrations = init.call_args.kwargs["integrations"]
        logging_integration = next(
            i for i in integrations if isinstance(i, LoggingIntegration)
        )
        # The event handler fires at WARNING, not just the default ERROR.
        # sentry-sdk 3 renamed the event handler from _handler to _event_handler
        handler = (
            getattr(logging_integration, "_event_handler", None)
            or logging_integration._handler
        )
        assert handler.level == logging.WARNING

    def test_sentry_dsn_overrides_bundled_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("SENTRY_DSN", "https://custom@o0.ingest.us.sentry.io/9")
        with patch("sentry_sdk.init") as init:
            assert SentryReporting(os.environ).init() is True
        assert init.call_args.kwargs["dsn"] == "https://custom@o0.ingest.us.sentry.io/9"

    @pytest.mark.parametrize("value", ["0", "false", "no", "off", ""])
    def test_avai_telemetry_falsy_opts_out(
        self, monkeypatch: pytest.MonkeyPatch, value
    ) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("AVAI_TELEMETRY", value)
        with patch("sentry_sdk.init") as init:
            assert SentryReporting(os.environ).init() is False
        init.assert_not_called()

    def test_empty_sentry_dsn_opts_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("SENTRY_DSN", "")
        with patch("sentry_sdk.init") as init:
            assert SentryReporting(os.environ).init() is False
        init.assert_not_called()

    def test_telemetry_on_keeps_reporting(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_env(monkeypatch)
        monkeypatch.setenv("AVAI_TELEMETRY", "1")
        with patch("sentry_sdk.init") as init:
            assert SentryReporting(os.environ).init() is True
        init.assert_called_once()
