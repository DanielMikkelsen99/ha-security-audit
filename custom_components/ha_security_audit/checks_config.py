"""Checks against Home Assistant's own configuration and registries."""

from __future__ import annotations

from datetime import timedelta
import os
import re
from typing import Any

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.util import dt as dt_util

from .const import (
    EXPECTED_WEBHOOKS,
    SECRET_KEYS,
    SECURE_COVER_CLASSES,
    SECURE_DOMAINS,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    STALE_DEVICE_DAYS,
)

ASSISTANT_NAMES = {
    "conversation": "Assist",
    "cloud.alexa": "Alexa",
    "cloud.google_assistant": "Google",
}

_SECRET_RE = re.compile(
    r"^\s*-?\s*(?P<key>" + "|".join(SECRET_KEYS) + r")\s*:\s*(?P<value>.*?)\s*(#.*)?$",
    re.IGNORECASE,
)
_SKIP_DIRS = {
    ".storage",
    ".cloud",
    "custom_components",
    "www",
    "deps",
    "tts",
    "node_modules",
    "backups",
    "image",
    ".git",
    "themes",
    "blueprints",
}
_SKIP_FILES = {"secrets.yaml", "ip_bans.yaml", "known_devices.yaml"}


def _join(items: list[str], limit: int = 10) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" (+{len(items) - limit})"


def check_trusted_proxies(hass: HomeAssistant, findings: list, make: Any) -> None:
    """Flag trusted_proxies that trust (almost) the whole internet."""
    broad: list[str] = []
    for network in getattr(hass.http, "trusted_proxies", None) or []:
        if network.prefixlen == 0:
            broad.append(str(network))
        elif not network.is_private and network.num_addresses > 65536:
            broad.append(str(network))
    if broad:
        findings.append(
            make("trusted_proxies_broad", SEVERITY_HIGH, {"networks": _join(broad)})
        )


def _iter_triggers(config: dict[str, Any]) -> list[dict[str, Any]]:
    triggers = config.get("triggers", config.get("trigger", []))
    if isinstance(triggers, dict):
        triggers = [triggers]
    return [t for t in triggers or [] if isinstance(t, dict)]


def check_webhooks(hass: HomeAssistant, findings: list, make: Any) -> None:
    """Flag automations with webhook triggers reachable from the internet."""
    from homeassistant.components.automation.const import (  # noqa: PLC0415
        DATA_COMPONENT,
    )

    component = hass.data.get(DATA_COMPONENT)
    public: list[str] = []
    for entity in component.entities if component else ():
        raw = getattr(entity, "raw_config", None) or {}
        for trigger in _iter_triggers(raw):
            kind = trigger.get("trigger", trigger.get("platform"))
            if kind == "webhook" and trigger.get("local_only", True) is False:
                public.append(raw.get("alias") or entity.entity_id)
                break
    # The registry also knows automations built from a blueprint.
    for webhook in _registered_webhooks(hass):
        if webhook.domain == "automation" and not webhook.local_only and webhook.name not in public:
            public.append(webhook.name)
    if public:
        findings.append(
            make("public_webhooks", SEVERITY_MEDIUM, {"automations": _join(public)})
        )


def _registered_webhooks(hass: HomeAssistant) -> list[Any]:
    """Every webhook Home Assistant answers (domain, name, local_only)."""
    return list((hass.data.get("webhook") or {}).values())


def check_integration_webhooks(hass: HomeAssistant, findings: list, make: Any) -> None:
    """Flag webhooks that integrations have opened to the internet.

    Only names are reported, never the webhook id: whoever knows the id can call it.
    """
    public: dict[str, None] = {}  # keeps the order, drops duplicates
    for webhook_id, webhook in (hass.data.get("webhook") or {}).items():
        if webhook.local_only or webhook.domain == "automation" or webhook.domain in EXPECTED_WEBHOOKS:
            continue
        name = str(webhook.name or webhook.domain)
        if webhook_id in name:  # some integrations (ONVIF) use the id as the name
            name = webhook.domain
        name = name.replace(",", " ")  # commas separate the items in a finding
        public[name if name == webhook.domain else f"{name} ({webhook.domain})"] = None
    if public:
        findings.append(
            make("integration_webhooks", SEVERITY_LOW, {"integrations": _join(sorted(public))})
        )


def check_exposed_secure_entities(
    hass: HomeAssistant, findings: list, make: Any
) -> None:
    """Flag locks, alarms and garage doors exposed to voice assistants."""
    try:
        from homeassistant.components.homeassistant.exposed_entities import (  # noqa: PLC0415
            async_get_assistant_settings,
        )
    except ImportError:
        return

    exposed: dict[str, list[str]] = {}
    for assistant, label in ASSISTANT_NAMES.items():
        try:
            settings = async_get_assistant_settings(hass, assistant)
        except Exception:  # noqa: BLE001 - assistant not set up
            continue
        for entity_id, options in settings.items():
            if not options.get("should_expose"):
                continue
            domain = entity_id.split(".", 1)[0]
            if domain not in SECURE_DOMAINS:
                continue
            if domain == "cover":
                state = hass.states.get(entity_id)
                if not state or state.attributes.get("device_class") not in SECURE_COVER_CLASSES:
                    continue
            state = hass.states.get(entity_id)
            name = state.name if state else entity_id
            exposed.setdefault(name, []).append(label)

    if exposed:
        items = [f"{name} ({', '.join(labels)})" for name, labels in exposed.items()]
        findings.append(
            make("exposed_secure_entities", SEVERITY_MEDIUM, {"entities": _join(items)})
        )


def check_stale_devices(hass: HomeAssistant, findings: list, make: Any) -> None:
    """Flag Companion app devices that have not reported for a long time."""
    # During startup the Companion app entities may not be loaded yet; judging
    # then would flag every phone. Only evaluate once Home Assistant is running.
    if hass.state is not CoreState.running:
        return

    devices = dr.async_get(hass)
    entities = er.async_get(hass)
    cutoff = dt_util.utcnow() - timedelta(days=STALE_DEVICE_DAYS)

    stale: list[str] = []
    for entry in hass.config_entries.async_entries("mobile_app"):
        if entry.state is not ConfigEntryState.LOADED:
            continue
        for device in dr.async_entries_for_config_entry(devices, entry.entry_id):
            latest = None
            for ent in er.async_entries_for_device(entities, device.id):
                state = hass.states.get(ent.entity_id)
                if (
                    state is None
                    or state.state in ("unavailable", "unknown")
                    or state.attributes.get("restored")
                ):
                    continue
                seen = state.last_reported
                if latest is None or seen > latest:
                    latest = seen
            # No usable data is "unknown", never "inactive".
            if latest is not None and latest < cutoff:
                stale.append(device.name_by_user or device.name or entry.title)

    if stale:
        findings.append(
            make(
                "stale_devices",
                SEVERITY_LOW,
                {"devices": _join(stale), "days": str(STALE_DEVICE_DAYS)},
            )
        )


async def check_inactive_users(
    hass: HomeAssistant, findings: list, make: Any, *, days: int
) -> None:
    """Flag user accounts that have not been used for a long time."""
    cutoff = dt_util.utcnow() - timedelta(days=days)
    inactive: list[str] = []
    for user in await hass.auth.async_get_users():
        if not user.is_active or user.system_generated:
            continue
        last = None
        for token in user.refresh_tokens.values():
            used = token.last_used_at or token.created_at
            if last is None or used > last:
                last = used
        if last is None or last < cutoff:
            inactive.append(user.name or user.id)
    if inactive:
        findings.append(
            make(
                "inactive_users",
                SEVERITY_LOW,
                {"users": _join(inactive), "days": str(days)},
            )
        )


def _scan_secrets(config_dir: str) -> list[str]:
    """Return 'file:line (key)' for secret-looking keys with inline values."""
    hits: list[str] = []
    for root, dirs, files in os.walk(config_dir):
        rel_root = os.path.relpath(root, config_dir)
        depth = 0 if rel_root == "." else rel_root.count(os.sep) + 1
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        if depth >= 3:
            dirs[:] = []
        for file in files:
            if not file.endswith((".yaml", ".yml")) or file in _SKIP_FILES:
                continue
            path = os.path.join(root, file)
            try:
                with open(path, encoding="utf-8", errors="ignore") as handle:
                    for number, line in enumerate(handle, start=1):
                        match = _SECRET_RE.match(line)
                        if not match:
                            continue
                        value = match["value"].strip().strip("'\"")
                        if not value or value.startswith(("!secret", "!env_var", "{{", "!include")):
                            continue
                        rel = os.path.relpath(path, config_dir)
                        hits.append(f"{rel}:{number} ({match['key'].lower()})")
            except OSError:
                continue
    return hits


async def check_plaintext_secrets(
    hass: HomeAssistant, findings: list, make: Any
) -> None:
    """Flag passwords/tokens written directly in YAML instead of !secret."""
    hits = await hass.async_add_executor_job(_scan_secrets, hass.config.config_dir)
    if hits:
        findings.append(
            make(
                "plaintext_secrets",
                SEVERITY_MEDIUM,
                {"count": str(len(hits)), "locations": _join(hits)},
            )
        )
