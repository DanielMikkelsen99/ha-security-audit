"""Binary sensors (problem flags) for the Security Audit integration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import SEVERITY_ORDER, local_texts
from .coordinator import SecurityAuditConfigEntry
from .entity import SecurityAuditEntity


@dataclass(frozen=True, kw_only=True)
class AuditBinarySensorDescription(BinarySensorEntityDescription):
    """Binary sensor that is on when any of `finding_keys` is present."""

    finding_keys: tuple[str, ...]


BINARY_SENSORS: tuple[AuditBinarySensorDescription, ...] = (
    AuditBinarySensorDescription(
        key="mfa_missing",
        translation_key="mfa_missing",
        finding_keys=("admin_without_mfa", "user_without_mfa"),
    ),
    AuditBinarySensorDescription(
        key="insecure_auth_provider",
        translation_key="insecure_auth_provider",
        finding_keys=("legacy_api_password", "trusted_networks_bypass", "trusted_networks"),
    ),
    AuditBinarySensorDescription(
        key="external_without_https",
        translation_key="external_without_https",
        finding_keys=("external_without_https",),
    ),
    AuditBinarySensorDescription(
        key="ip_ban_disabled",
        translation_key="ip_ban_disabled",
        finding_keys=("ip_ban_disabled",),
    ),
    AuditBinarySensorDescription(
        key="stale_tokens",
        translation_key="stale_tokens",
        finding_keys=("stale_tokens",),
    ),
    AuditBinarySensorDescription(
        key="failed_logins",
        translation_key="failed_logins",
        finding_keys=("failed_logins",),
    ),
    AuditBinarySensorDescription(
        key="updates_pending",
        translation_key="updates_pending",
        finding_keys=("core_update_pending", "updates_pending"),
    ),
    AuditBinarySensorDescription(
        key="apps_insecure",
        translation_key="apps_insecure",
        finding_keys=("app_protection_disabled", "app_elevated", "app_apparmor_disabled"),
    ),
    AuditBinarySensorDescription(
        key="ssh_insecure",
        translation_key="ssh_insecure",
        finding_keys=("ssh_password", "ssh_port_open"),
    ),
    AuditBinarySensorDescription(
        key="backup_problem",
        translation_key="backup_problem",
        finding_keys=("no_backup", "backup_old", "backup_unencrypted", "backup_not_offsite"),
    ),
    AuditBinarySensorDescription(
        key="vulnerabilities",
        translation_key="vulnerabilities",
        finding_keys=("core_vulnerable", "integration_vulnerable"),
    ),
    AuditBinarySensorDescription(
        key="unmaintained_integrations",
        translation_key="unmaintained_integrations",
        finding_keys=("integration_archived", "integration_unmaintained"),
    ),
    AuditBinarySensorDescription(
        key="proxy_misconfigured",
        translation_key="proxy_misconfigured",
        finding_keys=("trusted_proxies_broad",),
    ),
    AuditBinarySensorDescription(
        key="public_webhooks",
        translation_key="public_webhooks",
        finding_keys=("public_webhooks",),
    ),
    AuditBinarySensorDescription(
        key="exposed_secure_entities",
        translation_key="exposed_secure_entities",
        finding_keys=("exposed_secure_entities",),
    ),
    AuditBinarySensorDescription(
        key="stale_devices",
        translation_key="stale_devices",
        finding_keys=("stale_devices",),
    ),
    AuditBinarySensorDescription(
        key="plaintext_secrets",
        translation_key="plaintext_secrets",
        finding_keys=("plaintext_secrets",),
    ),
    AuditBinarySensorDescription(
        key="inactive_users",
        translation_key="inactive_users",
        finding_keys=("inactive_users",),
    ),
    AuditBinarySensorDescription(
        key="ssl_certificate",
        translation_key="ssl_certificate",
        finding_keys=("ssl_invalid", "ssl_expired", "ssl_expiring"),
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SecurityAuditConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up binary sensors."""
    coordinator = entry.runtime_data
    async_add_entities(AuditBinarySensor(coordinator, d) for d in BINARY_SENSORS)


class AuditBinarySensor(SecurityAuditEntity, BinarySensorEntity):
    """On when the related security problem is detected."""

    entity_description: AuditBinarySensorDescription
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    @property
    def is_on(self) -> bool:
        return self.coordinator.data.has(*self.entity_description.finding_keys)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        matches = [
            f
            for f in self.coordinator.data.findings
            if f.key in self.entity_description.finding_keys
        ]
        if not matches:
            return {"details": local_texts(self.hass.config.language)["ok"]}
        worst = min(matches, key=lambda f: SEVERITY_ORDER.index(f.severity))
        return {
            "severity": worst.severity,
            "problem": "\n".join(f.title for f in matches),
            "details": "\n\n".join(f.description for f in matches if f.description),
        }
