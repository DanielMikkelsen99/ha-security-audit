"""Coordinator for the Security Audit integration."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .checks import AuditResult, async_run_audit
from .const import (
    BAN_LOGGER,
    CONF_CREATE_REPAIRS,
    CONF_FAILED_LOGIN_THRESHOLD,
    CONF_SCAN_INTERVAL,
    CONF_STALE_TOKEN_DAYS,
    DEFAULT_CREATE_REPAIRS,
    DEFAULT_FAILED_LOGIN_THRESHOLD,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_STALE_TOKEN_DAYS,
    DOMAIN,
    EVENT_FAILED_LOGIN,
    FAILED_LOGIN_MARKER,
    LOGGER,
    REPAIR_SEVERITIES,
    SEVERITY_CRITICAL,
)

type SecurityAuditConfigEntry = ConfigEntry[SecurityAuditCoordinator]

_ISSUE_SEVERITY = {
    SEVERITY_CRITICAL: ir.IssueSeverity.CRITICAL,
}


class _FailedLoginHandler(logging.Handler):
    """Logging handler that picks up failed login warnings from HA's ban module."""

    def __init__(self, coordinator: SecurityAuditCoordinator) -> None:
        super().__init__(logging.WARNING)
        self._coordinator = coordinator

    def emit(self, record: logging.LogRecord) -> None:
        try:
            if FAILED_LOGIN_MARKER not in record.getMessage():
                return
            args = record.args if isinstance(record.args, tuple) else ()
            ip = str(args[0]) if args else "unknown"
            url = str(args[2]) if len(args) > 2 else ""
            self._coordinator.hass.loop.call_soon_threadsafe(
                self._coordinator.record_failed_login, ip, url
            )
        except Exception:  # noqa: BLE001 - never break logging
            self.handleError(record)


class SecurityAuditCoordinator(DataUpdateCoordinator[AuditResult]):
    """Runs the audit periodically and tracks failed logins."""

    config_entry: SecurityAuditConfigEntry

    def __init__(self, hass: HomeAssistant, entry: SecurityAuditConfigEntry) -> None:
        hours = entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        super().__init__(
            hass,
            LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(hours=hours),
        )
        self._failed_logins: deque[tuple[datetime, str]] = deque(maxlen=5000)
        self._handler: _FailedLoginHandler | None = None
        self._active_issues: set[str] = set()

    # ---- failed login monitoring -------------------------------------------

    @callback
    def start_login_monitor(self) -> None:
        """Attach the log handler."""
        self._handler = _FailedLoginHandler(self)
        logging.getLogger(BAN_LOGGER).addHandler(self._handler)

    @callback
    def stop_login_monitor(self) -> None:
        """Detach the log handler."""
        if self._handler:
            logging.getLogger(BAN_LOGGER).removeHandler(self._handler)
            self._handler = None

    @callback
    def record_failed_login(self, ip: str, url: str) -> None:
        """Record a failed login and fire an event for automations."""
        self._failed_logins.append((dt_util.utcnow(), ip))
        self.hass.bus.async_fire(
            EVENT_FAILED_LOGIN,
            {"ip": ip, "url": url, "count_24h": len(self._recent_failed_logins())},
        )
        self.hass.async_create_task(self.async_request_refresh())

    def _recent_failed_logins(self) -> list[tuple[datetime, str]]:
        cutoff = dt_util.utcnow() - timedelta(hours=24)
        while self._failed_logins and self._failed_logins[0][0] < cutoff:
            self._failed_logins.popleft()
        return list(self._failed_logins)

    # ---- audit ---------------------------------------------------------------

    async def _async_update_data(self) -> AuditResult:
        options = self.config_entry.options
        try:
            result = await async_run_audit(
                self.hass,
                stale_token_days=options.get(
                    CONF_STALE_TOKEN_DAYS, DEFAULT_STALE_TOKEN_DAYS
                ),
                failed_logins=self._recent_failed_logins(),
                failed_login_threshold=options.get(
                    CONF_FAILED_LOGIN_THRESHOLD, DEFAULT_FAILED_LOGIN_THRESHOLD
                ),
            )
        except Exception as err:
            raise UpdateFailed(f"Security audit failed: {err}") from err

        self._sync_repairs(result)
        return result

    @callback
    def _sync_repairs(self, result: AuditResult) -> None:
        """Create Repairs issues for serious findings and clear resolved ones."""
        wanted = {}
        if self.config_entry.options.get(CONF_CREATE_REPAIRS, DEFAULT_CREATE_REPAIRS):
            wanted = {
                f.key: f for f in result.findings if f.severity in REPAIR_SEVERITIES
            }

        for key, finding in wanted.items():
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                key,
                is_fixable=False,
                is_persistent=False,
                severity=_ISSUE_SEVERITY.get(finding.severity, ir.IssueSeverity.ERROR),
                translation_key=key,
                translation_placeholders=finding.placeholders,
            )

        for key in self._active_issues - wanted.keys():
            ir.async_delete_issue(self.hass, DOMAIN, key)
        self._active_issues = set(wanted)

    @callback
    def clear_repairs(self) -> None:
        """Remove all issues created by this integration."""
        for key in self._active_issues:
            ir.async_delete_issue(self.hass, DOMAIN, key)
        self._active_issues.clear()
