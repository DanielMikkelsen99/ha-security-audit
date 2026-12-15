"""A check without an answer is "not checked", never "OK"; startup never waits for the network."""

from __future__ import annotations

import datetime as dt
import types

import pytest

from conftest import FakeHass, run

from custom_components.ha_security_audit import checks, checks_config, checks_remote, checks_system
from custom_components.ha_security_audit.const import CHECK_FINDINGS, UNCHECKED_FAILED, UNCHECKED_OFFLINE, UNCHECKED_PENDING

CORE = "/repos/home-assistant/core/security-advisories?per_page=100"
ADVISORY = {"cve_id": "CVE-1", "description": "x" * 5000, "vulnerabilities": [{"vulnerable_version_range": "< 2.0.0", "package": {}}]}


class Response:
    def __init__(self, status=200, data=None, headers=None):
        self.status, self._data, self.headers = status, data, headers or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self):
        return self._data


class GitHub:
    """Fake GitHub: `answer(path)` returns a Response or raises."""

    def __init__(self, monkeypatch, answer):
        self.answer, self.calls = answer, []
        monkeypatch.setattr(checks_remote, "async_get_clientsession", lambda hass: self)

    def get(self, url, headers=None):
        path = url.removeprefix("https://api.github.com")
        self.calls.append(path)
        return self.answer(path)


class Store:
    def __init__(self, data=None):
        self.data = data

    async def async_load(self):
        return self.data

    def async_delay_save(self, func, delay):
        self.data = func()


def offline(path):
    raise OSError("offline")


def healthy(path):
    if "advisories" in path:
        return Response(data=[])
    return Response(data={"archived": False, "pushed_at": dt.datetime.now(dt.timezone.utc).isoformat(), "description": "long"})


@pytest.fixture(autouse=True)
def integrations(monkeypatch):
    async def custom(hass):
        return {
            f"i{n}": types.SimpleNamespace(name=f"I{n}", version="1.0.0", manifest={"documentation": f"https://github.com/me/i{n}"})
            for n in range(5)
        }

    monkeypatch.setattr(checks_remote, "async_get_custom_components", custom)
    monkeypatch.setattr(checks, "async_get_custom_components", custom)


def github_check(cache):
    findings, unchecked = [], {}
    run(checks_remote.async_check_github(FakeHass(), findings, checks.Finding, cache, unchecked))
    return findings, unchecked


def test_answers_give_a_clean_result(monkeypatch):
    GitHub(monkeypatch, healthy)
    assert github_check(checks_remote.GitHubCache()) == ([], {})


def test_offline_is_not_checked_and_gives_up_quickly(monkeypatch):
    github = GitHub(monkeypatch, offline)
    findings, unchecked = github_check(checks_remote.GitHubCache())
    assert findings == []
    assert unchecked == {"vulnerabilities": UNCHECKED_FAILED, "unmaintained_integrations": UNCHECKED_FAILED}
    assert len(github.calls) == 2  # not 11 timeouts in a row


def test_rate_limit_stops_asking_until_it_resets(monkeypatch):
    reset = str(dt.datetime.now(dt.timezone.utc).timestamp() + 600)
    github = GitHub(monkeypatch, lambda p: Response(403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}))
    cache = checks_remote.GitHubCache()
    assert github_check(cache)[1]["vulnerabilities"] == UNCHECKED_FAILED
    github_check(cache)
    assert len(github.calls) == 1


def test_one_failing_repository_does_not_hide_a_known_problem(monkeypatch):
    def answer(path):
        if "/me/i1/security" in path:
            return Response(data=[ADVISORY])
        return Response(500) if "/me/i2" in path else healthy(path)

    GitHub(monkeypatch, answer)
    findings, unchecked = github_check(checks_remote.GitHubCache())
    result = checks.AuditResult(findings, {}, 85, None, unchecked)
    assert result.problem("vulnerabilities") is True
    assert result.problem("unmaintained_integrations") is None


def test_cache_survives_a_restart_and_is_small(monkeypatch):
    store = Store()
    GitHub(monkeypatch, lambda p: Response(data=[ADVISORY]) if "advisories" in p else healthy(p))
    github_check(checks_remote.GitHubCache(store))
    assert "xxx" not in str(store.data) and len(store.data) == 11
    github = GitHub(monkeypatch, offline)
    findings, unchecked = github_check(checks_remote.GitHubCache(store))  # after the restart
    assert github.calls == [] and unchecked == {}
    assert [f.key for f in findings] == ["integration_vulnerable"]


@pytest.mark.parametrize(("days", "checked"), [(3, True), (8, False)])
def test_old_answers_count_for_a_week(monkeypatch, days, checked):
    store = Store()
    GitHub(monkeypatch, healthy)
    github_check(checks_remote.GitHubCache(store))
    for entry in store.data.values():
        entry["at"] -= days * 86400
    GitHub(monkeypatch, offline)
    assert (github_check(checks_remote.GitHubCache(store))[1] == {}) is checked


# --- The whole audit ---------------------------------------------------------

@pytest.fixture
def audit(monkeypatch):
    ran = []

    def slow(name, error=None):
        async def check(*args):
            ran.append(name)
            if error:
                raise error

        return check

    async def users(*args, **kwargs):
        return None

    for name in ("async_check_apps", "async_check_backups"):
        monkeypatch.setattr(checks_system, name, slow(name))
    for name in ("async_check_ssl", "async_check_github"):
        monkeypatch.setattr(checks_remote, name, slow(name))
    monkeypatch.setattr(checks_config, "check_plaintext_secrets", slow("secrets"))
    monkeypatch.setattr(checks_config, "check_inactive_users", users)
    for name in ("check_stale_devices", "check_exposed_secure_entities"):
        monkeypatch.setattr(checks_config, name, lambda *a: None)
    monkeypatch.setattr(checks, "_check_users", users)

    def go(**kwargs):
        ran.clear()
        hass = FakeHass()
        hass.auth = types.SimpleNamespace(auth_providers=[])
        hass.states = types.SimpleNamespace(async_all=lambda domain: [])
        result = run(checks.async_run_audit(hass, stale_token_days=90, failed_logins=[], failed_login_threshold=10, github_cache=object(), **kwargs))
        return result, list(ran)

    go.slow = slow
    return go


def test_startup_skips_everything_slow(audit):
    result, ran = audit(startup=True)
    assert ran == [] and not result.complete
    assert set(result.unchecked.values()) == {UNCHECKED_PENDING}
    assert result.problem("vulnerabilities") is None and result.problem("ip_ban_disabled") is False


def test_full_audit_runs_everything(audit):
    result, ran = audit()
    assert len(ran) == 5 and result.complete and result.unchecked == {}
    assert all(result.problem(check) is False for check in CHECK_FINDINGS)


def test_online_checks_off_is_not_ok_but_complete(audit):
    result, ran = audit(online_checks=False)
    assert "async_check_github" not in ran and result.complete
    assert result.unchecked == dict.fromkeys(("vulnerabilities", "unmaintained_integrations", "ssl_certificate"), UNCHECKED_OFFLINE)


def test_a_crashing_check_is_not_ok(audit, monkeypatch):
    monkeypatch.setattr(checks_system, "async_check_backups", audit.slow("backups", RuntimeError("x")))
    assert audit()[0].unchecked == {"backup_problem": UNCHECKED_FAILED}
