"""Run: python3 -m pytest tests  (no Home Assistant needed)."""

from __future__ import annotations

from ipaddress import ip_network
import types

import pytest

from conftest import FakeHass, make, run

from custom_components.ha_security_audit import blocking, checks, checks_config, login_monitor
from custom_components.ha_security_audit.const import SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_WEIGHTS


# --- Score -------------------------------------------------------------------

def test_score_is_100_without_findings():
    assert checks.calculate_score([]) == 100


def test_score_drops_by_severity_and_never_goes_below_zero():
    one = checks.calculate_score([checks.Finding("x", SEVERITY_CRITICAL)])
    assert one == 100 - SEVERITY_WEIGHTS[SEVERITY_CRITICAL]
    assert checks.calculate_score([checks.Finding("x", SEVERITY_CRITICAL)] * 50) == 0


def test_more_severe_findings_cost_more():
    w = SEVERITY_WEIGHTS
    assert w[SEVERITY_CRITICAL] > w[SEVERITY_HIGH] > w[SEVERITY_MEDIUM] > w[SEVERITY_LOW] >= 0


# --- Auth providers ----------------------------------------------------------

def _hass_with_providers(*providers):
    hass = FakeHass()
    hass.auth = types.SimpleNamespace(auth_providers=[types.SimpleNamespace(type=t, config=c) for t, c in providers])
    return hass


def test_legacy_api_password_is_critical():
    findings = []
    checks._check_auth_providers(_hass_with_providers(("legacy_api_password", {})), findings)
    assert [(f.key, f.severity) for f in findings] == [("legacy_api_password", SEVERITY_CRITICAL)]


def test_trusted_networks_bypass_is_high_and_plain_is_medium():
    findings = []
    checks._check_auth_providers(_hass_with_providers(("trusted_networks", {"allow_bypass_login": True}), ("trusted_networks", {})), findings)
    assert [(f.key, f.severity) for f in findings] == [("trusted_networks_bypass", SEVERITY_HIGH), ("trusted_networks", SEVERITY_MEDIUM)]


def test_normal_login_gives_no_finding():
    findings = []
    checks._check_auth_providers(_hass_with_providers(("homeassistant", {})), findings)
    assert findings == []


# --- ip_bans.yaml ------------------------------------------------------------

def test_count_banned_ips(tmp_path):
    path = tmp_path / "ip_bans.yaml"
    assert checks._count_banned_ips(str(path)) == 0
    path.write_text("1.2.3.4:\n  banned_at: '2026-01-01T00:00:00'\n5.6.7.8:\n  banned_at: '2026-01-02T00:00:00'\n")
    assert checks._count_banned_ips(str(path)) == 2
    path.write_text(": : not yaml : [")
    assert checks._count_banned_ips(str(path)) == 0


# --- Trusted proxies ---------------------------------------------------------

@pytest.mark.parametrize(
    ("networks", "flagged"),
    [
        (["172.30.32.0/23", "127.0.0.1/32"], False),  # the add-on network and localhost are fine
        (["0.0.0.0/0"], True),
        (["::/0"], True),
        (["8.0.0.0/8"], True),  # a big public range
        (["10.0.0.0/8"], False),  # big but private
    ],
)
def test_trusted_proxies(networks, flagged):
    findings = []
    checks_config.check_trusted_proxies(FakeHass(trusted_proxies=[ip_network(n) for n in networks]), findings, make)
    assert bool(findings) is flagged
    if flagged:
        assert findings[0].key == "trusted_proxies_broad" and findings[0].severity == SEVERITY_HIGH


# --- Webhook triggers --------------------------------------------------------

@pytest.mark.parametrize(
    ("config", "public"),
    [
        ({"triggers": [{"trigger": "webhook", "webhook_id": "a", "local_only": False}]}, True),
        ({"trigger": {"platform": "webhook", "webhook_id": "a", "local_only": False}}, True),  # old syntax
        ({"triggers": [{"trigger": "webhook", "webhook_id": "a"}]}, False),  # local_only defaults to True
        ({"triggers": [{"trigger": "state", "entity_id": "x"}]}, False),
    ],
)
def test_public_webhooks(config, public):
    hass = FakeHass()
    entity = types.SimpleNamespace(raw_config={"alias": "Dørklokke", **config}, entity_id="automation.x")
    hass.data["automation_component"] = types.SimpleNamespace(entities=[entity])
    findings = []
    checks_config.check_webhooks(hass, findings, make)
    assert bool(findings) is public
    if public:
        assert findings[0].key == "public_webhooks" and findings[0].placeholders["automations"] == "Dørklokke"


def test_webhooks_without_automations_loaded():
    findings = []
    checks_config.check_webhooks(FakeHass(), findings, make)
    assert findings == []


# --- Plaintext secrets in YAML -----------------------------------------------

def test_scan_secrets_finds_inline_passwords_only(tmp_path):
    (tmp_path / "configuration.yaml").write_text(
        "mqtt:\n"
        "  password: hunter2\n"
        "  username: me\n"
        "notify:\n"
        "  - api_key: !secret notify_key\n"
        "  - token: \"{{ states('x') }}\"\n"
        "  - token: ''\n"
        "  # password: commented-out\n"
    )
    (tmp_path / "secrets.yaml").write_text("password: in-secrets-is-fine\n")
    (tmp_path / ".storage").mkdir()
    (tmp_path / ".storage" / "x.yaml").write_text("password: hidden-dir-skipped\n")
    (tmp_path / "packages").mkdir()
    (tmp_path / "packages" / "alarm.yaml").write_text("alarm:\n  code: 1234\n")
    hits = checks_config._scan_secrets(str(tmp_path))
    assert hits[0] == "configuration.yaml:2 (password)"
    assert all("secrets.yaml" not in h and ".storage" not in h for h in hits)
    assert not any(":5 " in h or ":6 " in h or ":7 " in h or ":8 " in h for h in hits)


def test_plaintext_secrets_finding(tmp_path):
    (tmp_path / "configuration.yaml").write_text("x:\n  password: hunter2\n")
    findings = []
    run(checks_config.check_plaintext_secrets(FakeHass(config_dir=str(tmp_path)), findings, make))
    assert findings and findings[0].key == "plaintext_secrets" and findings[0].placeholders["count"] == "1"


# --- Login monitor helpers ---------------------------------------------------

def test_network_of_groups_addresses():
    assert login_monitor.network_of("93.184.216.34") == "93.184.216.0/24"
    assert login_monitor.network_of("2001:db8:1234:5678::1") == "2001:db8:1234::/48"
    assert login_monitor.network_of("not an ip") is None
    assert login_monitor.network_of(None) is None


def test_parse_and_match_networks():
    nets = login_monitor.parse_networks("192.168.0.0/24, 10.0.0.1\n bogus 2001:db8::/32")
    assert len(nets) == 3
    assert login_monitor.in_networks("192.168.0.206", nets)
    assert login_monitor.in_networks("2001:db8::5", nets)
    assert not login_monitor.in_networks("8.8.8.8", nets)
    assert not login_monitor.in_networks("8.8.8.8", [])


def test_is_public_ip():
    assert login_monitor.is_public_ip("8.8.8.8")
    assert not login_monitor.is_public_ip("192.168.0.10")
    assert not login_monitor.is_public_ip("127.0.0.1")
    assert not login_monitor.is_public_ip("")


# --- Blocking IPs ------------------------------------------------------------

def test_parse_ip_rejects_garbage():
    assert str(blocking.parse_ip(" 1.2.3.4 ")) == "1.2.3.4"
    with pytest.raises(blocking.BlockError):
        blocking.parse_ip("1.2.3")


def test_never_blocks_localhost_or_a_trusted_proxy():
    hass = FakeHass(trusted_proxies=[ip_network("172.30.32.0/23")])
    for ip in ("127.0.0.1", "::1", "0.0.0.0", "172.30.33.5"):
        with pytest.raises(blocking.BlockError):
            blocking._validate_blockable(hass, blocking.parse_ip(ip))
    blocking._validate_blockable(hass, blocking.parse_ip("8.8.8.8"))


def test_block_without_ip_ban_enabled_explains_how():
    with pytest.raises(blocking.BlockError, match="ip_ban_enabled"):
        run(blocking.async_block_ip(FakeHass(), "8.8.8.8"))


def test_remove_from_ban_file(tmp_path):
    path = tmp_path / "ip_bans.yaml"
    assert blocking._remove_from_file(str(path), "1.2.3.4") is False
    path.write_text("1.2.3.4:\n  banned_at: x\n5.6.7.8:\n  banned_at: y\n")
    assert blocking._remove_from_file(str(path), "1.2.3.4") is True
    assert "1.2.3.4" not in path.read_text() and "5.6.7.8" in path.read_text()
    assert blocking._remove_from_file(str(path), "9.9.9.9") is False
    assert blocking._remove_from_file(str(path), "5.6.7.8") is True
    assert path.read_text() == ""
