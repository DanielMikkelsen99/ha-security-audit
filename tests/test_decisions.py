"""Accepted risks, new findings and integrations' webhooks."""

from __future__ import annotations

from datetime import date
import json
import os
import types

import pytest

from conftest import ROOT, FakeHass, make

from custom_components.ha_security_audit import checks, checks_config
from custom_components.ha_security_audit.checks import Finding
from custom_components.ha_security_audit.const import CHECK_FINDINGS, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_LOW, SEVERITY_MEDIUM
from custom_components.ha_security_audit.decisions import AcceptedRisks, KnownFindings, subjects

TODAY = date(2026, 12, 15)


def apps(*names, severity=SEVERITY_MEDIUM):
    return Finding("app_elevated", severity, {"apps": ", ".join(names)})


# --- Accepting ---------------------------------------------------------------

def test_subjects_ignore_what_changes_by_itself():
    assert subjects({"count": "3", "days": "90", "tokens": "a (x), b (x)"}) == {"a (x)", "b (x)"}
    assert subjects({"count": "1", "locations": "configuration.yaml:12 (password)"}) == subjects({"count": "2", "locations": "configuration.yaml:40 (password)"})


def test_accepted_risk_covers_only_what_was_seen():
    risks = AcceptedRisks()
    risks.accept(apps("Frigate", "Portainer"), " ok ", None, TODAY)
    assert risks.data["app_elevated"]["note"] == "ok"
    assert risks.covers(apps("Frigate", "Portainer"))
    assert risks.covers(apps("Frigate"))  # less than before
    assert not risks.covers(apps("Frigate", "Portainer", "New"))  # one more
    assert not risks.covers(apps("Frigate", severity=SEVERITY_HIGH))  # more serious
    assert not risks.covers(Finding("many_admins", SEVERITY_LOW, {"count": "3"}))


def test_decision_lasts_to_the_end_of_its_last_day():
    risks = AcceptedRisks()
    risks.accept(apps("A"), "", "2026-12-20", TODAY)
    assert risks.expire(date(2026, 12, 20)) == [] and risks.covers(apps("A"))
    assert risks.expire(date(2026, 12, 21)) == ["app_elevated"] and not risks.covers(apps("A"))


def test_accepted_risk_costs_nothing_and_is_no_problem():
    result = checks.AuditResult([apps("A"), Finding("many_admins", SEVERITY_LOW, {"count": "3"})], {}, 89, None)
    risks = AcceptedRisks()
    risks.accept(result.findings[0], "", None, TODAY)
    result.apply_decisions(risks)
    assert [f.key for f in result.findings] == ["many_admins"] and [f.key for f in result.accepted] == ["app_elevated"]
    assert result.score == 97 and result.problem("apps_insecure") is False
    risks.withdraw(["app_elevated"])
    result.apply_decisions(risks)
    assert result.score == 89 and result.problem("apps_insecure") is True and result.accepted == []


# --- New findings ------------------------------------------------------------

def audit(known, active, accepted=(), score=100, undecided=(), expired=()):
    return [f.key for f in known.update(list(active), list(accepted), score, undecided=set(undecided), expired=list(expired))]


def test_first_audit_is_no_news_and_the_next_is():
    known = KnownFindings()
    assert audit(known, [apps("A")], score=92) == []
    known = KnownFindings(json.loads(json.dumps(known.data)))  # a restart
    assert audit(known, [apps("A")], score=92) == []
    assert audit(known, [apps("A", "B")], score=92) == ["app_elevated"]
    assert audit(known, [apps("A", "B")], score=92) == []
    assert audit(known, [apps("B", severity=SEVERITY_CRITICAL)], score=75) == ["app_elevated"]


def test_solved_and_back_again_is_news():
    known = KnownFindings()
    audit(known, [apps("A")])
    audit(known, [])
    assert audit(known, [apps("A")]) == ["app_elevated"]


def test_a_check_that_failed_in_between_is_no_news():
    known = KnownFindings()
    audit(known, [apps("A")])
    audit(known, [], undecided=["app_elevated"])
    assert audit(known, [apps("A")]) == []


def test_accepting_is_no_news_but_running_out_is():
    known = KnownFindings()
    audit(known, [apps("A")])
    assert audit(known, [], accepted=[apps("A")]) == []
    assert audit(known, [apps("A")]) == []  # taken back by the user
    assert audit(known, [apps("A")], expired=["app_elevated"]) == ["app_elevated"]


# --- Webhooks ----------------------------------------------------------------

def hook(domain, name, local_only=False):
    return types.SimpleNamespace(domain=domain, name=name, local_only=local_only)


def test_integration_webhooks():
    hass = FakeHass()
    hass.data["webhook"] = {
        "secret-1": hook("switchbot_cloud", "SwitchBot"),
        "secret-2": hook("switchbot_cloud", "SwitchBot"),
        "secret-3": hook("mobile_app", "Phone"),
        "secret-4": hook("onvif", "Camera", local_only=True),
        "secret-5": hook("automation", "Doorbell"),
        "secret-6": hook("netatmo", "netatmo"),
    }
    findings = []
    checks_config.check_integration_webhooks(hass, findings, make)
    assert [(f.key, f.severity, f.placeholders) for f in findings] == [
        ("integration_webhooks", SEVERITY_LOW, {"integrations": "SwitchBot (switchbot_cloud), netatmo"})
    ]
    assert "secret" not in str(findings)


def test_webhook_id_used_as_name_is_not_shown():
    hass = FakeHass()
    hass.data["webhook"] = {"onvif08f9": hook("onvif", "onvif08f9"), "abc123": hook("x", "X abc123")}
    findings = []
    checks_config.check_integration_webhooks(hass, findings, make)
    assert findings[0].placeholders == {"integrations": "onvif, x"}


def test_no_webhooks():
    findings = []
    checks_config.check_integration_webhooks(FakeHass(), findings, make)
    assert findings == []


def test_blueprint_automation_is_found_through_the_registry():
    hass = FakeHass()
    entity = types.SimpleNamespace(raw_config={"alias": "Own", "triggers": [{"trigger": "webhook", "local_only": False}]}, entity_id="automation.own")
    hass.data["automation_component"] = types.SimpleNamespace(entities=[entity])
    hass.data["webhook"] = {"1": hook("automation", "Own"), "2": hook("automation", "From blueprint"), "3": hook("automation", "Local", True)}
    findings = []
    checks_config.check_webhooks(hass, findings, make)
    assert findings[0].placeholders["automations"] == "Own, From blueprint"


# --- Translations ------------------------------------------------------------

@pytest.mark.parametrize("name", ["strings.json", "translations/en.json", "translations/da.json"])
def test_every_finding_is_explained_and_can_be_accepted(name):
    with open(os.path.join(ROOT, "custom_components", "ha_security_audit", name), encoding="utf-8") as file:
        data = json.load(file)
    assert set(data["issues"]) == {key for keys in CHECK_FINDINGS.values() for key in keys} | {"many_admins"}
    for issue in data["issues"].values():
        steps = issue["fix_flow"]["step"]
        assert issue["title"] and steps["init"]["description"] and steps["init"]["menu_options"]["accept"]
        assert set(steps["accept"]["data"]) == {"note", "until"}
