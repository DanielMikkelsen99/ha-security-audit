"""Security checks run against the local Home Assistant instance."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import os
from typing import Any

import yaml

from homeassistant.auth.models import TOKEN_TYPE_LONG_LIVED_ACCESS_TOKEN
from homeassistant.core import HomeAssistant
from homeassistant.loader import async_get_custom_components
from homeassistant.util import dt as dt_util

from .const import (
    CHECK_FINDINGS,
    CORE_UPDATE_ENTITIES,
    LOGGER,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_WEIGHTS,
    UNCHECKED_FAILED,
    UNCHECKED_OFFLINE,
    UNCHECKED_PENDING,
)

from .decisions import AcceptedRisks


@dataclass(slots=True)
class Finding:
    """A single security finding."""

    key: str
    severity: str
    placeholders: dict[str, str] = field(default_factory=dict)
    title: str = ""
    description: str = ""
    # Set when the user has accepted this finding: {"note", "accepted", "until", ...}
    decision: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return the finding as a plain dict for state attributes."""
        return {
            "key": self.key,
            "severity": self.severity,
            "title": self.title or self.key,
            **self.placeholders,
        }


@dataclass(slots=True)
class AuditResult:
    """Result of a full audit run."""

    findings: list[Finding]
    stats: dict[str, Any]
    score: int
    checked_at: datetime
    # Checks (binary sensor keys) without an answer -> why.
    unchecked: dict[str, str] = field(default_factory=dict)
    # Findings the user has accepted; they are no problem and cost no points.
    accepted: list[Finding] = field(default_factory=list)

    def apply_decisions(self, risks: AcceptedRisks) -> None:
        """Split the findings into problems and accepted risks, and score the problems."""
        everything = [*self.findings, *self.accepted]
        order = list(SEVERITY_WEIGHTS)
        everything.sort(key=lambda f: order.index(f.severity))
        for finding in everything:
            finding.decision = risks.data[finding.key] if risks.covers(finding) else None
        self.findings = [f for f in everything if f.decision is None]
        self.accepted = [f for f in everything if f.decision is not None]
        self.score = calculate_score(self.findings)

    @property
    def complete(self) -> bool:
        """False for the short audit during startup, before the slow checks have run."""
        return UNCHECKED_PENDING not in self.unchecked.values()

    def has(self, *keys: str) -> bool:
        """Return True if any of the given finding keys is present."""
        return any(f.key in keys for f in self.findings)

    def problem(self, check: str) -> bool | None:
        """True = problem found, False = checked and fine, None = not checked."""
        if self.has(*CHECK_FINDINGS[check]):
            return True
        return None if check in self.unchecked else False

    def get(self, key: str) -> Finding | None:
        """Return the finding with the given key, if present."""
        return next((f for f in self.findings if f.key == key), None)


def _join(items: list[str], limit: int = 10) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" (+{len(items) - limit})"


def calculate_score(findings: list[Finding]) -> int:
    """Calculate a 0-100 score from the findings."""
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return max(0, 100 - penalty)


def _external_access(hass: HomeAssistant) -> tuple[bool, str | None, bool]:
    """Return (externally_reachable, external_url, via_cloud)."""
    via_cloud = False
    if "cloud" in hass.config.components:
        try:
            from homeassistant.components import cloud  # noqa: PLC0415

            if cloud.async_active_subscription(hass):
                cloud.async_remote_ui_url(hass)  # raises if remote UI is off
                via_cloud = True
        except Exception:  # noqa: BLE001 - cloud not available / remote off
            via_cloud = False

    external_url = hass.config.external_url
    return bool(external_url) or via_cloud, external_url, via_cloud


def _ip_ban_enabled(hass: HomeAssistant) -> bool | None:
    """Return whether the IP ban middleware is active, or None if unknown."""
    try:
        from homeassistant.components.http.ban import (  # noqa: PLC0415
            KEY_BAN_MANAGER,
        )

        return KEY_BAN_MANAGER in hass.http.app
    except Exception:  # noqa: BLE001 - internal API changed
        return None


def _count_banned_ips(path: str) -> int:
    """Count entries in ip_bans.yaml (runs in executor)."""
    if not os.path.isfile(path):
        return 0
    try:
        with open(path, encoding="utf-8") as file:
            data = yaml.safe_load(file)
    except (OSError, yaml.YAMLError) as err:
        LOGGER.debug("Could not read %s: %s", path, err)
        return 0
    return len(data) if isinstance(data, dict) else 0


def _check_auth_providers(hass: HomeAssistant, findings: list[Finding]) -> None:
    for provider in hass.auth.auth_providers:
        if provider.type == "legacy_api_password":
            findings.append(Finding("legacy_api_password", SEVERITY_CRITICAL))
        elif provider.type == "trusted_networks":
            if provider.config.get("allow_bypass_login"):
                findings.append(Finding("trusted_networks_bypass", SEVERITY_HIGH))
            else:
                findings.append(Finding("trusted_networks", SEVERITY_MEDIUM))


async def _check_users(
    hass: HomeAssistant,
    findings: list[Finding],
    stats: dict[str, Any],
    *,
    external: bool,
    stale_token_days: int,
) -> None:
    users = [
        user
        for user in await hass.auth.async_get_users()
        if user.is_active and not user.system_generated
    ]
    admins = [user for user in users if user.is_admin]

    admins_without_mfa: list[str] = []
    users_without_mfa: list[str] = []
    for user in users:
        if getattr(user, "local_only", False):
            continue
        if await hass.auth.async_get_enabled_mfa(user):
            continue
        (admins_without_mfa if user.is_admin else users_without_mfa).append(
            user.name or user.id
        )

    if admins_without_mfa:
        findings.append(
            Finding(
                "admin_without_mfa",
                SEVERITY_CRITICAL if external else SEVERITY_HIGH,
                {"users": _join(admins_without_mfa)},
            )
        )
    if users_without_mfa and external:
        findings.append(
            Finding(
                "user_without_mfa",
                SEVERITY_MEDIUM,
                {"users": _join(users_without_mfa)},
            )
        )
    if len(admins) > 2:
        findings.append(
            Finding("many_admins", SEVERITY_LOW, {"count": str(len(admins))})
        )

    cutoff = dt_util.utcnow() - timedelta(days=stale_token_days)
    long_lived = 0
    stale: list[str] = []
    for user in users:
        for token in user.refresh_tokens.values():
            if token.token_type != TOKEN_TYPE_LONG_LIVED_ACCESS_TOKEN:
                continue
            long_lived += 1
            last_activity = token.last_used_at or token.created_at
            if last_activity < cutoff:
                stale.append(f"{token.client_name} ({user.name})")

    if stale:
        findings.append(
            Finding(
                "stale_tokens",
                SEVERITY_MEDIUM,
                {
                    "count": str(len(stale)),
                    "days": str(stale_token_days),
                    "tokens": _join(stale),
                },
            )
        )

    stats.update(
        users=len(users),
        admins=len(admins),
        admins_without_mfa=len(admins_without_mfa),
        users_without_mfa=len(users_without_mfa),
        long_lived_tokens=long_lived,
        stale_tokens=len(stale),
    )


def _check_updates(
    hass: HomeAssistant, findings: list[Finding], stats: dict[str, Any]
) -> None:
    core: list[str] = []
    other = 0
    for state in hass.states.async_all("update"):
        if state.state != "on":
            continue
        if state.entity_id in CORE_UPDATE_ENTITIES:
            core.append(state.attributes.get("friendly_name", state.entity_id))
        else:
            other += 1

    if core:
        findings.append(
            Finding("core_update_pending", SEVERITY_MEDIUM, {"updates": _join(core)})
        )
    if other:
        findings.append(Finding("updates_pending", SEVERITY_LOW, {"count": str(other)}))
    stats["pending_updates"] = len(core) + other


async def _safe(unchecked: dict[str, str], checks: tuple[str, ...], coro: Any) -> None:
    """Run one check; a failing check is logged and marked as not checked, never fatal."""
    try:
        await coro
    except Exception as err:  # noqa: BLE001
        LOGGER.warning("Security Audit check '%s' failed: %s", ", ".join(checks), err)
        unchecked.update(dict.fromkeys(checks, UNCHECKED_FAILED))


async def _sync(func: Any, *args: Any) -> None:
    func(*args)


async def async_run_audit(
    hass: HomeAssistant,
    *,
    stale_token_days: int,
    failed_logins: list[tuple[datetime, str]],
    failed_login_threshold: int,
    github_cache: Any = None,
    online_checks: bool = True,
    startup: bool = False,
) -> AuditResult:
    """Run all checks and return the result.

    With `startup` the checks that wait for the network, the Supervisor, backup
    storage or the disk are left for the next run, so they never delay Home Assistant.
    """
    findings: list[Finding] = []
    unchecked: dict[str, str] = {}
    stats: dict[str, Any] = {}

    external, external_url, via_cloud = _external_access(hass)
    stats.update(external_access=external, via_cloud=via_cloud)

    # Auth
    _check_auth_providers(hass, findings)
    await _check_users(
        hass, findings, stats, external=external, stale_token_days=stale_token_days
    )

    # Network exposure
    if external_url and external_url.lower().startswith("http://"):
        findings.append(
            Finding("external_without_https", SEVERITY_CRITICAL, {"url": external_url})
        )

    ip_ban = _ip_ban_enabled(hass)
    stats["ip_ban_enabled"] = ip_ban
    if external and ip_ban is False:
        findings.append(Finding("ip_ban_disabled", SEVERITY_MEDIUM))

    stats["banned_ips"] = await hass.async_add_executor_job(
        _count_banned_ips, hass.config.path("ip_bans.yaml")
    )

    # Failed logins (last 24 h, collected by the coordinator)
    stats["failed_logins_24h"] = len(failed_logins)
    stats["failed_login_ips"] = dict(
        Counter(ip for _, ip in failed_logins).most_common(20)
    )
    if failed_logins:
        ips = sorted({ip for _, ip in failed_logins})
        findings.append(
            Finding(
                "failed_logins",
                SEVERITY_HIGH
                if len(failed_logins) >= failed_login_threshold
                else SEVERITY_LOW,
                {"count": str(len(failed_logins)), "ips": _join(ips)},
            )
        )

    # Software
    _check_updates(hass, findings, stats)
    stats["custom_integrations"] = len(await async_get_custom_components(hass))

    # Extended checks (each isolated so one failure cannot break the audit)
    from . import checks_config, checks_remote, checks_system  # noqa: PLC0415

    args = (hass, findings, Finding)
    await _safe(unchecked, ("proxy_misconfigured",), _sync(checks_config.check_trusted_proxies, *args))
    await _safe(unchecked, ("public_webhooks",), _sync(checks_config.check_webhooks, *args))
    if external:
        await _safe(unchecked, ("public_webhooks",), _sync(checks_config.check_integration_webhooks, *args))
    await _safe(unchecked, ("exposed_secure_entities",), _sync(checks_config.check_exposed_secure_entities, *args))
    await _safe(unchecked, ("inactive_users",), checks_config.check_inactive_users(*args, days=stale_token_days))

    online = ("vulnerabilities", "unmaintained_integrations", "ssl_certificate")
    if not online_checks:
        unchecked.update(dict.fromkeys(online, UNCHECKED_OFFLINE))
    if startup:
        slow = ("apps_insecure", "ssh_insecure", "backup_problem", "stale_devices", "plaintext_secrets")
        # These ran above, but what they look at may not be loaded yet.
        early = ("updates_pending", "public_webhooks", "exposed_secure_entities")
        unchecked.update(dict.fromkeys(slow + early + (online if online_checks else ()), UNCHECKED_PENDING))
    else:
        await _safe(unchecked, ("apps_insecure", "ssh_insecure"), checks_system.async_check_apps(hass, findings, stats, Finding))
        await _safe(unchecked, ("backup_problem",), checks_system.async_check_backups(hass, findings, stats, Finding))
        await _safe(unchecked, ("stale_devices",), _sync(checks_config.check_stale_devices, *args))
        await _safe(unchecked, ("plaintext_secrets",), checks_config.check_plaintext_secrets(*args))
        if online_checks:
            await _safe(
                unchecked, ("ssl_certificate",), checks_remote.async_check_ssl(hass, findings, stats, Finding, unchecked)
            )
            if github_cache is not None:
                await _safe(
                    unchecked,
                    ("vulnerabilities", "unmaintained_integrations"),
                    checks_remote.async_check_github(hass, findings, Finding, github_cache, unchecked),
                )

    order = list(SEVERITY_WEIGHTS)
    findings.sort(key=lambda f: order.index(f.severity))

    return AuditResult(
        findings=findings,
        stats=stats,
        score=calculate_score(findings),
        checked_at=dt_util.utcnow(),
        unchecked=unchecked,
    )
