"""Checks that need the network: GitHub advisories/repo status and TLS certificate."""

from __future__ import annotations

from datetime import datetime, timedelta
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

from awesomeversion import AwesomeVersion, AwesomeVersionException

from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.loader import async_get_custom_components
from homeassistant.util import dt as dt_util

from .const import (
    GITHUB_CACHE_HOURS,
    LOGGER,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SSL_WARN_DAYS,
    UNMAINTAINED_DAYS,
)

_GITHUB_RE = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)", re.IGNORECASE)
_API = "https://api.github.com"
_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}


def _join(items: list[str], limit: int = 10) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" (+{len(items) - limit})"


def _version(value: str | None) -> AwesomeVersion | None:
    if not value:
        return None
    try:
        version = AwesomeVersion(str(value).strip().lstrip("vV"))
        return version if version.valid else None
    except AwesomeVersionException:
        return None


def version_in_range(version: str, spec: str | None) -> bool:
    """Evaluate a GitHub advisory range like '>= 2023.1.0, < 2023.9.2'."""
    current = _version(version)
    if current is None or not spec:
        return False
    for part in spec.split(","):
        match = re.match(r"\s*(<=|>=|<|>|=)?\s*(\S+)\s*$", part)
        if not match:
            return False
        operator = match.group(1) or "="
        bound = _version(match.group(2))
        if bound is None:
            return False
        try:
            ok = {
                "<": current < bound,
                "<=": current <= bound,
                ">": current > bound,
                ">=": current >= bound,
                "=": current == bound,
            }[operator]
        except AwesomeVersionException:
            return False
        if not ok:
            return False
    return True


def _repo_from_manifest(manifest: dict[str, Any]) -> str | None:
    for key in ("issue_tracker", "documentation"):
        match = _GITHUB_RE.search(manifest.get(key) or "")
        if match:
            repo = match.group(2).removesuffix(".git")
            return f"{match.group(1)}/{repo}"
    return None


class GitHubCache:
    """Caches GitHub responses so the audit stays well below the API rate limit."""

    def __init__(self) -> None:
        self._data: dict[str, tuple[datetime, Any]] = {}

    async def get(self, hass: HomeAssistant, path: str) -> Any:
        now = dt_util.utcnow()
        cached = self._data.get(path)
        if cached and now - cached[0] < timedelta(hours=GITHUB_CACHE_HOURS):
            return cached[1]
        session = async_get_clientsession(hass)
        try:
            async with session.get(f"{_API}{path}", headers=_HEADERS, timeout=15) as resp:
                if resp.status == 404:
                    data = None
                elif resp.status != 200:
                    LOGGER.debug("GitHub %s returned %s", path, resp.status)
                    return cached[1] if cached else None
                else:
                    data = await resp.json()
        except Exception as err:  # noqa: BLE001 - offline / rate limited
            LOGGER.debug("GitHub request %s failed: %s", path, err)
            return cached[1] if cached else None
        self._data[path] = (now, data)
        return data


def _affected(advisories: Any, version: str) -> list[str]:
    hits: list[str] = []
    for advisory in advisories or []:
        if not isinstance(advisory, dict) or advisory.get("withdrawn_at"):
            continue
        for vuln in advisory.get("vulnerabilities") or []:
            if version_in_range(version, vuln.get("vulnerable_version_range")):
                hits.append(advisory.get("cve_id") or advisory.get("ghsa_id") or "?")
                break
    return hits


async def async_check_github(
    hass: HomeAssistant, findings: list, stats: dict[str, Any], make: Any, cache: GitHubCache
) -> None:
    """Known vulnerabilities (core + custom integrations) and unmaintained repos."""
    core_hits = _affected(
        await cache.get(hass, "/repos/home-assistant/core/security-advisories?per_page=100"),
        HA_VERSION,
    )
    if core_hits:
        findings.append(
            make(
                "core_vulnerable",
                SEVERITY_CRITICAL,
                {"version": HA_VERSION, "advisories": _join(core_hits)},
            )
        )

    vulnerable: list[str] = []
    archived: list[str] = []
    unmaintained: list[str] = []
    cutoff = dt_util.utcnow() - timedelta(days=UNMAINTAINED_DAYS)

    for integration in (await async_get_custom_components(hass)).values():
        repo = _repo_from_manifest(integration.manifest)
        if not repo:
            continue
        name = integration.name
        version = str(integration.version or "")

        hits = _affected(
            await cache.get(hass, f"/repos/{repo}/security-advisories?per_page=100"),
            version,
        )
        if hits:
            vulnerable.append(f"{name} {version} ({', '.join(hits)})")

        info = await cache.get(hass, f"/repos/{repo}")
        if not isinstance(info, dict):
            continue
        if info.get("archived"):
            archived.append(name)
            continue
        pushed = dt_util.parse_datetime(info.get("pushed_at") or "")
        if pushed and pushed < cutoff:
            unmaintained.append(f"{name} ({pushed.date().isoformat()})")

    if vulnerable:
        findings.append(
            make("integration_vulnerable", SEVERITY_HIGH, {"integrations": _join(vulnerable)})
        )
    if archived:
        findings.append(
            make("integration_archived", SEVERITY_MEDIUM, {"integrations": _join(archived)})
        )
    if unmaintained:
        findings.append(
            make(
                "integration_unmaintained",
                SEVERITY_LOW,
                {"integrations": _join(unmaintained), "days": str(UNMAINTAINED_DAYS)},
            )
        )


def _fetch_cert_expiry(host: str, port: int) -> datetime:
    """Connect with TLS and return the certificate's notAfter (runs in executor)."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    return datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notAfter"]), tz=dt_util.UTC
    )


async def async_check_ssl(
    hass: HomeAssistant, findings: list, stats: dict[str, Any], make: Any
) -> None:
    """Check the external URL's TLS certificate."""
    url = hass.config.external_url
    if not url or not url.lower().startswith("https://"):
        return
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return
    port = parsed.port or 443
    try:
        expires = await hass.async_add_executor_job(_fetch_cert_expiry, host, port)
    except ssl.SSLCertVerificationError as err:
        findings.append(
            make("ssl_invalid", SEVERITY_HIGH, {"host": host, "error": str(err.verify_message or err)})
        )
        return
    except (OSError, ssl.SSLError) as err:
        LOGGER.debug("Could not check certificate for %s: %s", host, err)
        return

    days_left = (expires - dt_util.utcnow()).days
    stats["ssl_days_left"] = days_left
    if days_left < 0:
        findings.append(make("ssl_expired", SEVERITY_CRITICAL, {"host": host}))
    elif days_left <= SSL_WARN_DAYS:
        findings.append(
            make("ssl_expiring", SEVERITY_MEDIUM, {"host": host, "days": str(days_left)})
        )
