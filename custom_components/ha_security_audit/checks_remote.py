"""Checks that need the network: GitHub advisories/repo status and TLS certificate."""

from __future__ import annotations

import asyncio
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
    GITHUB_MAX_STALE_DAYS,
    LOGGER,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SSL_WARN_DAYS,
    UNCHECKED_FAILED,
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


class NotAvailable(Exception):
    """GitHub gave no answer and there is no recent one to fall back on."""


def _slim(data: Any) -> Any:
    """Keep only the fields the checks use, so the stored cache stays small."""
    if isinstance(data, list):
        return [
            {
                "cve_id": item.get("cve_id"),
                "ghsa_id": item.get("ghsa_id"),
                "withdrawn_at": item.get("withdrawn_at"),
                "vulnerabilities": [
                    {"vulnerable_version_range": vuln.get("vulnerable_version_range")}
                    for vuln in item.get("vulnerabilities") or []
                ],
            }
            for item in data
            if isinstance(item, dict)
        ]
    if isinstance(data, dict):
        return {"archived": data.get("archived"), "pushed_at": data.get("pushed_at")}
    return None


class GitHubCache:
    """Caches GitHub's answers, also across restarts, to stay well below the API rate limit."""

    def __init__(self, store: Any = None) -> None:
        self._store = store
        self._loaded = store is None
        self._data: dict[str, dict[str, Any]] = {}  # path -> {"at": timestamp, "data": answer}
        self._failures = 0
        self._limited_until = 0.0

    async def async_begin(self) -> None:
        """Call at the start of every audit."""
        self._failures = 0
        if self._loaded:
            return
        self._loaded = True
        try:
            self._data = await self._store.async_load() or {}
        except Exception as err:  # noqa: BLE001 - a broken cache is only a slower audit
            LOGGER.debug("Could not read the GitHub cache: %s", err)

    def _age(self, path: str) -> float | None:
        entry = self._data.get(path)
        return dt_util.utcnow().timestamp() - entry["at"] if entry else None

    async def get(self, hass: HomeAssistant, path: str) -> Any:
        """Return GitHub's answer (None = no such page). Raises NotAvailable without a usable one."""
        age = self._age(path)
        if age is not None and age < GITHUB_CACHE_HOURS * 3600:
            return self._data[path]["data"]
        # After two failures in a row or a rate limit, do not wait for every other request too.
        if self._failures < 2 and dt_util.utcnow().timestamp() >= self._limited_until:
            if await self._fetch(hass, path):
                return self._data[path]["data"]
        if age is not None and age < GITHUB_MAX_STALE_DAYS * 86400:
            return self._data[path]["data"]
        raise NotAvailable(path)

    async def _fetch(self, hass: HomeAssistant, path: str) -> bool:
        session = async_get_clientsession(hass)
        now = dt_util.utcnow().timestamp()
        try:
            async with asyncio.timeout(15), session.get(f"{_API}{path}", headers=_HEADERS) as resp:
                if resp.status in (404, 410, 451):  # no such repository (any more)
                    data = None
                elif resp.status == 200:
                    data = _slim(await resp.json())
                else:
                    LOGGER.debug("GitHub %s returned %s", path, resp.status)
                    if resp.status in (403, 429) and resp.headers.get("X-RateLimit-Remaining") == "0":
                        self._limited_until = float(resp.headers.get("X-RateLimit-Reset") or now + 3600)
                    return False
        except Exception as err:  # noqa: BLE001 - offline
            LOGGER.debug("GitHub request %s failed: %s", path, err)
            self._failures += 1
            return False
        self._failures = 0
        self._data[path] = {"at": now, "data": data}
        if self._store is not None:
            self._store.async_delay_save(self._to_store, 10)
        return True

    def _to_store(self) -> dict[str, Any]:
        oldest = dt_util.utcnow().timestamp() - GITHUB_MAX_STALE_DAYS * 86400
        return {path: entry for path, entry in self._data.items() if entry["at"] > oldest}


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
    hass: HomeAssistant, findings: list, make: Any, cache: GitHubCache, unchecked: dict[str, str]
) -> None:
    """Known vulnerabilities (core + custom integrations) and unmaintained repos."""
    await cache.async_begin()
    try:
        core_hits = _affected(
            await cache.get(hass, "/repos/home-assistant/core/security-advisories?per_page=100"),
            HA_VERSION,
        )
    except NotAvailable:
        unchecked["vulnerabilities"] = UNCHECKED_FAILED
        core_hits = []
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

        try:
            hits = _affected(
                await cache.get(hass, f"/repos/{repo}/security-advisories?per_page=100"),
                version,
            )
        except NotAvailable:
            unchecked["vulnerabilities"] = UNCHECKED_FAILED
            hits = []
        if hits:
            vulnerable.append(f"{name} {version} ({', '.join(hits)})")

        try:
            info = await cache.get(hass, f"/repos/{repo}")
        except NotAvailable:
            unchecked["unmaintained_integrations"] = UNCHECKED_FAILED
            continue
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
    hass: HomeAssistant, findings: list, stats: dict[str, Any], make: Any, unchecked: dict[str, str]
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
        unchecked["ssl_certificate"] = UNCHECKED_FAILED
        return

    days_left = (expires - dt_util.utcnow()).days
    stats["ssl_days_left"] = days_left
    if days_left < 0:
        findings.append(make("ssl_expired", SEVERITY_CRITICAL, {"host": host}))
    elif days_left <= SSL_WARN_DAYS:
        findings.append(
            make("ssl_expiring", SEVERITY_MEDIUM, {"host": host, "days": str(days_left)})
        )
