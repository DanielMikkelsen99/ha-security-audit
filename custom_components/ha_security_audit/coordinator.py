"""Coordinator for the Security Audit integration."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
import logging
import re

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.storage import Store
from homeassistant.helpers.translation import async_get_translations
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .blocking import BlockError, async_block_ip, can_block, get_ban_manager, parse_ip
from .checks import AuditResult, async_run_audit
from .checks_remote import GitHubCache
from .decisions import AcceptedRisks, KnownFindings
from .login_monitor import LoginMonitor, is_public_ip, parse_networks
from .const import (
    ACTION_BLOCK_PREFIX,
    ACTION_IGNORE_PREFIX,
    BAN_LOGGER,
    CHECK_FINDINGS,
    CONF_CREATE_REPAIRS,
    CONF_FAILED_LOGIN_THRESHOLD,
    CONF_IP_THRESHOLD,
    CONF_IP_WINDOW,
    CONF_ALERT_NEW_NETWORKS,
    CONF_NOTIFY_FINDINGS,
    CONF_NOTIFY_NEW_LOGINS,
    CONF_NOTIFY_SERVICE,
    CONF_ONLINE_CHECKS,
    CONF_SCAN_INTERVAL,
    CONF_STALE_TOKEN_DAYS,
    CONF_TRUSTED_LOGIN_NETWORKS,
    DEFAULT_ALERT_NEW_NETWORKS,
    DEFAULT_CREATE_REPAIRS,
    DEFAULT_FAILED_LOGIN_THRESHOLD,
    DEFAULT_IP_THRESHOLD,
    DEFAULT_IP_WINDOW,
    DEFAULT_NOTIFY_FINDINGS,
    DEFAULT_NOTIFY_NEW_LOGINS,
    DEFAULT_ONLINE_CHECKS,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_STALE_TOKEN_DAYS,
    DOMAIN,
    EVENT_FAILED_LOGIN,
    EVENT_IP_BLOCKED,
    EVENT_IP_THRESHOLD,
    EVENT_NEW_FINDINGS,
    FAILED_LOGIN_MARKER,
    LOGGER,
    MOBILE_APP_ACTION_EVENT,
    QUIET_FINDINGS,
    REPAIR_SEVERITIES,
    RETRY_MINUTES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    UNCHECKED_FAILED,
    UNCHECKED_OFFLINE,
)

type SecurityAuditConfigEntry = ConfigEntry[SecurityAuditCoordinator]

_ISSUE_SEVERITY = {
    SEVERITY_CRITICAL: ir.IssueSeverity.CRITICAL,
    SEVERITY_HIGH: ir.IssueSeverity.ERROR,
}

_FAILED_LOGIN_RE = re.compile(
    r"invalid authentication from (?P<host>\S+) \((?P<ip>[^)]+)\)\."
    r"(?: Requested URL: '(?P<url>[^']*)')?"
)

_TEXTS = {
    "en": {
        "title": "🚨 Failed logins to Home Assistant",
        "message": "{count} failed login attempts from {ip}{host} in the last {window} minutes.",
        "no_block": " IP ban is disabled, so the IP cannot be blocked from here.",
        "block": "Block IP",
        "ignore": "Ignore",
        "blocked_title": "✅ IP blocked",
        "blocked_message": "{ip} is now blocked in Home Assistant.",
        "failed_title": "⚠️ Could not block IP",
        "login_title": "🔐 New login to Home Assistant",
        "login_device": "{user} logged in on a new device: {client}",
        "login_ip": "{user} used Home Assistant from a new IP: {ip}",
        "login_from": " from {ip}",
        "finding_title": "🛡️ New security finding",
        "findings_title": "🛡️ {count} new security findings",
        "score_drop": "The score dropped from {old} to {new} %.",
        "score_same": "The score is {new} %.",
    },
    "da": {
        "title": "🚨 Mislykkede logins til Home Assistant",
        "message": "{count} mislykkede login-forsøg fra {ip}{host} de seneste {window} minutter.",
        "no_block": " IP-blokering er slået fra, så IP'en kan ikke blokeres herfra.",
        "block": "Bloker IP",
        "ignore": "Ignorer",
        "blocked_title": "✅ IP blokeret",
        "blocked_message": "{ip} er nu blokeret i Home Assistant.",
        "failed_title": "⚠️ Kunne ikke blokere IP",
        "login_title": "🔐 Nyt login til Home Assistant",
        "login_device": "{user} loggede ind på en ny enhed: {client}",
        "login_ip": "{user} brugte Home Assistant fra en ny IP: {ip}",
        "login_from": " fra {ip}",
        "finding_title": "🛡️ Nyt sikkerhedsfund",
        "findings_title": "🛡️ {count} nye sikkerhedsfund",
        "score_drop": "Scoren er faldet fra {old} til {new} %.",
        "score_same": "Scoren er {new} %.",
    },
}


def github_store(hass: HomeAssistant, entry_id: str) -> Store[dict]:
    """Where GitHub's answers are kept between restarts."""
    return Store(hass, 1, f"{DOMAIN}.{entry_id}.github")


def decisions_store(hass: HomeAssistant, entry_id: str) -> Store[dict]:
    """Where accepted risks and the last audit's findings are kept."""
    return Store(hass, 1, f"{DOMAIN}.{entry_id}.decisions")


class _FailedLoginHandler(logging.Handler):
    """Logging handler that picks up failed login warnings from HA's ban module."""

    def __init__(self, coordinator: SecurityAuditCoordinator) -> None:
        super().__init__(logging.WARNING)
        self._coordinator = coordinator

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
            if FAILED_LOGIN_MARKER not in message:
                return
            match = _FAILED_LOGIN_RE.search(message)
            ip = match["ip"] if match else "unknown"
            host = match["host"] if match else ""
            url = (match["url"] or "") if match else ""
            self._coordinator.hass.loop.call_soon_threadsafe(
                self._coordinator.record_failed_login, ip, host, url
            )
        except Exception:  # noqa: BLE001 - never break logging
            self.handleError(record)


class SecurityAuditCoordinator(DataUpdateCoordinator[AuditResult]):
    """Runs the audit periodically and tracks failed logins."""

    config_entry: SecurityAuditConfigEntry

    def __init__(self, hass: HomeAssistant, entry: SecurityAuditConfigEntry, version: str) -> None:
        self.version = version
        hours = entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        super().__init__(
            hass,
            LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(hours=hours),
        )
        self._failed_logins: deque[tuple[datetime, str]] = deque(maxlen=5000)
        self._ip_attempts: defaultdict[str, deque[datetime]] = defaultdict(deque)
        self._alerted: dict[str, datetime] = {}  # failed-login alerts, for the pause between them
        self._blockable: set[str] = set()  # IPs a notification offered to block
        self.risks = AcceptedRisks()
        self._known = KnownFindings()
        self._decisions_store = decisions_store(hass, entry.entry_id)
        self._handler: _FailedLoginHandler | None = None
        self._active_issues: set[str] = set()
        self._normal_interval = timedelta(hours=hours)
        # Set once Home Assistant has started; until then the slow checks wait.
        self.started = False
        self._github = GitHubCache(github_store(hass, entry.entry_id))
        self._login_monitor = LoginMonitor(
            hass, entry.entry_id, self._async_new_login, self._login_settings
        )

    def _login_settings(self) -> tuple[bool, list]:
        options = self.config_entry.options
        return (
            bool(options.get(CONF_ALERT_NEW_NETWORKS, DEFAULT_ALERT_NEW_NETWORKS)),
            parse_networks(options.get(CONF_TRUSTED_LOGIN_NETWORKS, "")),
        )

    # ---- options -------------------------------------------------------------

    @property
    def _ip_threshold(self) -> int:
        return int(self.config_entry.options.get(CONF_IP_THRESHOLD, DEFAULT_IP_THRESHOLD))

    @property
    def _ip_window(self) -> timedelta:
        minutes = self.config_entry.options.get(CONF_IP_WINDOW, DEFAULT_IP_WINDOW)
        return timedelta(minutes=int(minutes))

    @property
    def _texts(self) -> dict[str, str]:
        lang = (self.hass.config.language or "en").split("-")[0]
        return _TEXTS.get(lang, _TEXTS["en"])

    # ---- failed login monitoring -------------------------------------------

    @callback
    def start_monitoring(self) -> None:
        """Attach the log handler and listen for notification actions."""
        self._handler = _FailedLoginHandler(self)
        logging.getLogger(BAN_LOGGER).addHandler(self._handler)
        self.config_entry.async_on_unload(
            self.hass.bus.async_listen(
                MOBILE_APP_ACTION_EVENT, self._handle_notification_action
            )
        )

    async def async_start_login_monitor(self) -> None:
        """Start watching for logins from new devices / IPs."""
        await self._login_monitor.async_start()
        self.config_entry.async_on_unload(self._login_monitor.async_stop)

    async def _async_new_login(self, event: dict) -> None:
        """Notify about a login from a new device or a new public IP."""
        if not self.config_entry.options.get(
            CONF_NOTIFY_NEW_LOGINS, DEFAULT_NOTIFY_NEW_LOGINS
        ):
            return
        texts = self._texts
        ip = event.get("ip") or ""
        if event.get("new_device"):
            message = texts["login_device"].format(**event)
            if ip:
                message += texts["login_from"].format(ip=ip)
        else:
            message = texts["login_ip"].format(**event)

        data: dict = {"tag": f"{DOMAIN}_login_{ip}", "push": {"interruption-level": "time-sensitive"}}
        if is_public_ip(ip) and can_block(self.hass):
            # Allow blocking straight from the notification.
            self._blockable.add(ip)
            data["actions"] = [
                {"action": f"{ACTION_BLOCK_PREFIX}{ip}", "title": texts["block"]},
                {"action": f"{ACTION_IGNORE_PREFIX}{ip}", "title": texts["ignore"]},
            ]
        await self._async_notify(texts["login_title"], message, data)

    @callback
    def stop_monitoring(self) -> None:
        """Detach the log handler."""
        if self._handler:
            logging.getLogger(BAN_LOGGER).removeHandler(self._handler)
            self._handler = None

    @callback
    def record_failed_login(self, ip: str, host: str = "", url: str = "") -> None:
        """Record a failed login, fire events and alert when the threshold is hit."""
        now = dt_util.utcnow()
        self._failed_logins.append((now, ip))

        attempts = self._ip_attempts[ip]
        attempts.append(now)
        cutoff = now - self._ip_window
        while attempts and attempts[0] < cutoff:
            attempts.popleft()

        self.hass.bus.async_fire(
            EVENT_FAILED_LOGIN,
            {
                "ip": ip,
                "host": host,
                "url": url,
                "count_window": len(attempts),
                "count_24h": len(self._recent_failed_logins()),
            },
        )

        last_alert = self._alerted.get(ip)
        if len(attempts) >= self._ip_threshold and (
            last_alert is None or now - last_alert > self._ip_window
        ):
            self._alerted[ip] = now
            self._blockable.add(ip)
            self.hass.bus.async_fire(
                EVENT_IP_THRESHOLD,
                {"ip": ip, "host": host, "count": len(attempts)},
            )
            self.hass.async_create_task(self._async_alert(ip, host, len(attempts)))

        self.hass.async_create_task(self.async_request_refresh())

    def _recent_failed_logins(self) -> list[tuple[datetime, str]]:
        cutoff = dt_util.utcnow() - timedelta(hours=24)
        while self._failed_logins and self._failed_logins[0][0] < cutoff:
            self._failed_logins.popleft()
        for ip in [ip for ip, dq in self._ip_attempts.items() if not dq or dq[-1] < cutoff]:
            del self._ip_attempts[ip]
        return list(self._failed_logins)

    def _already_banned(self, ip: str) -> bool:
        manager = get_ban_manager(self.hass)
        if manager is None:
            return False
        try:
            return parse_ip(ip) in manager.ip_bans_lookup
        except BlockError:
            return False

    # ---- notifications -------------------------------------------------------

    async def _async_notify(
        self, title: str, message: str, data: dict | None = None, *, kind: str = "alert"
    ) -> None:
        service = (self.config_entry.options.get(CONF_NOTIFY_SERVICE) or "").strip()
        service = service.removeprefix("notify.")
        if not service:
            await self.hass.services.async_call(
                "persistent_notification",
                "create",
                {"title": title, "message": message, "notification_id": f"{DOMAIN}_{kind}"},
            )
            return
        payload: dict = {"title": title, "message": message}
        if data:
            payload["data"] = data
        try:
            await self.hass.services.async_call("notify", service, payload)
        except Exception as err:  # noqa: BLE001
            LOGGER.error("Could not send notification via notify.%s: %s", service, err)

    async def _async_alert(self, ip: str, host: str, count: int) -> None:
        if self._already_banned(ip):
            return
        texts = self._texts
        blockable = can_block(self.hass)
        message = texts["message"].format(
            count=count,
            ip=ip,
            host=f" ({host})" if host and host != ip else "",
            window=int(self._ip_window.total_seconds() // 60),
        )
        if not blockable:
            message += texts["no_block"]

        actions = []
        if blockable:
            actions.append({"action": f"{ACTION_BLOCK_PREFIX}{ip}", "title": texts["block"]})
        actions.append({"action": f"{ACTION_IGNORE_PREFIX}{ip}", "title": texts["ignore"]})

        await self._async_notify(
            texts["title"],
            message,
            {
                "tag": f"{DOMAIN}_{ip}",
                "actions": actions,
                "push": {"interruption-level": "time-sensitive"},
                "ttl": 0,
                "priority": "high",
            },
        )

    @callback
    def _handle_notification_action(self, event: Event) -> None:
        action = str(event.data.get("action", ""))
        if not action.startswith(ACTION_BLOCK_PREFIX):
            return
        ip = action.removeprefix(ACTION_BLOCK_PREFIX)
        # Only act on IPs this integration actually alerted about.
        if ip not in self._blockable:
            LOGGER.warning("Ignoring block request for %s: no alert was sent for it", ip)
            return
        self.hass.async_create_task(self._async_block_from_notification(ip))

    async def _async_block_from_notification(self, ip: str) -> None:
        texts = self._texts
        try:
            await async_block_ip(self.hass, ip)
        except BlockError as err:
            await self._async_notify(texts["failed_title"], str(err), {"tag": f"{DOMAIN}_{ip}"})
            return
        self.hass.bus.async_fire(EVENT_IP_BLOCKED, {"ip": ip, "source": "notification"})
        await self._async_notify(
            texts["blocked_title"],
            texts["blocked_message"].format(ip=ip),
            {"tag": f"{DOMAIN}_{ip}"},
        )
        await self.async_request_refresh()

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
                github_cache=self._github,
                online_checks=options.get(CONF_ONLINE_CHECKS, DEFAULT_ONLINE_CHECKS),
                startup=not self.started,
            )
        except Exception as err:
            raise UpdateFailed(f"Security audit failed: {err}") from err

        # GitHub did not answer (offline or rate limited): try again sooner.
        failed = any(
            result.unchecked.get(check) == UNCHECKED_FAILED
            for check in ("vulnerabilities", "unmaintained_integrations")
        )
        self.update_interval = (
            min(self._normal_interval, timedelta(minutes=RETRY_MINUTES)) if failed else self._normal_interval
        )
        await self._async_localize(result)
        # Only a complete audit can tell about a decision that has run out.
        expired = self.risks.expire(dt_util.now().date()) if result.complete else []
        result.apply_decisions(self.risks)
        self._sync_repairs(result)
        if result.complete:
            self._report_new_findings(result, expired)
        return result

    # ---- accepted risks and new findings --------------------------------------

    async def async_load_decisions(self) -> None:
        """Read the accepted risks and what the last audit found."""
        data = await self._decisions_store.async_load() or {}
        self.risks = AcceptedRisks(data.get("accepted"))
        self._known = KnownFindings(data.get("known"))

    async def _async_save_decisions(self) -> None:
        await self._decisions_store.async_save({"accepted": self.risks.data, "known": self._known.data})

    async def async_accept(self, key: str, note: str, until: str | None) -> bool:
        """Accept a finding as a known risk. False if it is no longer there."""
        finding = self.data.get(key)
        if finding is None:
            return False
        self.risks.accept(finding, note, until, dt_util.now().date())
        await self._async_decisions_changed()
        return True

    async def async_withdraw(self, keys: list[str]) -> None:
        """Take back accepted risks: their findings count again."""
        self.risks.withdraw(keys)
        await self._async_decisions_changed()

    async def _async_decisions_changed(self) -> None:
        self.data.apply_decisions(self.risks)
        if self.data.complete:
            self._known.score = self.data.score  # the user's own choice is no news
        await self._async_save_decisions()
        self._sync_repairs(self.data)
        self.async_update_listeners()

    @callback
    def _report_new_findings(self, result: AuditResult, expired: list[str]) -> None:
        """Notify about findings that were not there at the last audit."""
        old_score = self._known.score
        before = self._known.data
        new = self._known.update(
            result.findings,
            result.accepted,
            result.score,
            undecided={
                key
                for check, reason in result.unchecked.items()
                if reason in (UNCHECKED_FAILED, UNCHECKED_OFFLINE)
                for key in CHECK_FINDINGS[check]
            },
            expired=expired,
        )
        if expired or self._known.data != before:
            self.hass.async_create_task(self._async_save_decisions())
        new = [f for f in new if f.key not in QUIET_FINDINGS]
        if not new:
            return
        self.hass.bus.async_fire(
            EVENT_NEW_FINDINGS,
            {"old_score": old_score, "score": result.score, "findings": [f.as_dict() for f in new]},
        )
        if not self.config_entry.options.get(CONF_NOTIFY_FINDINGS, DEFAULT_NOTIFY_FINDINGS):
            return
        texts = self._texts
        if len(new) == 1:
            title = texts["finding_title"]
            lines = [new[0].title, new[0].description]
        else:
            title = texts["findings_title"].format(count=len(new))
            lines = [f"• {f.title}" for f in new]
        dropped = old_score is not None and result.score < old_score
        lines.append(texts["score_drop" if dropped else "score_same"].format(old=old_score, new=result.score))
        self.hass.async_create_task(
            self._async_notify(
                title,
                "\n".join(line for line in lines if line),
                # Tapping opens Repairs (url: iPhone, clickAction: Android).
                {"tag": f"{DOMAIN}_findings", "url": "/config/repairs", "clickAction": "/config/repairs"},
                kind="findings",
            )
        )

    async def _async_localize(self, result: AuditResult) -> None:
        """Attach human-readable title and description to each finding."""
        try:
            translations = await async_get_translations(
                self.hass, self.hass.config.language or "en", "issues", {DOMAIN}
            )
        except Exception:  # noqa: BLE001 - texts are a nice-to-have
            translations = {}
        for finding in result.findings:
            base = f"component.{DOMAIN}.issues.{finding.key}"
            finding.title = translations.get(f"{base}.title", finding.key)
            description = translations.get(f"{base}.fix_flow.step.init.description", "")
            try:
                description = description.format(**finding.placeholders)
            except (KeyError, IndexError, ValueError):
                pass
            finding.description = description.replace("`", "")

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
                is_fixable=True,  # the "fix" is to accept the risk, see repairs.py
                is_persistent=False,
                severity=_ISSUE_SEVERITY.get(finding.severity, ir.IssueSeverity.WARNING),
                translation_key=key,
                translation_placeholders=finding.placeholders,
            )

        # A check that failed this time says nothing: keep what it found last time.
        undecided = {
            key
            for check, reason in result.unchecked.items()
            if reason == UNCHECKED_FAILED
            for key in CHECK_FINDINGS[check]
        } & self._active_issues
        for key in self._active_issues - wanted.keys() - undecided:
            ir.async_delete_issue(self.hass, DOMAIN, key)
        self._active_issues = set(wanted) | undecided

    @callback
    def clear_repairs(self) -> None:
        """Remove all issues created by this integration."""
        for key in self._active_issues:
            ir.async_delete_issue(self.hass, DOMAIN, key)
        self._active_issues.clear()
