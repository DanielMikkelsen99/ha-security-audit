"""Sensors for the Security Audit integration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.util import dt as dt_util

from .checks import AuditResult
from .coordinator import SecurityAuditConfigEntry
from .entity import SecurityAuditEntity


@dataclass(frozen=True, kw_only=True)
class AuditSensorDescription(SensorEntityDescription):
    """Describes a Security Audit sensor."""

    value_fn: Callable[[AuditResult], Any]
    attrs_fn: Callable[[AuditResult], dict[str, Any]] | None = None


SENSORS: tuple[AuditSensorDescription, ...] = (
    AuditSensorDescription(
        key="security_score",
        translation_key="security_score",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda r: r.score if r.complete else None,
        attrs_fn=lambda r: {
            "not_checked": sorted(r.unchecked),
            "accepted": [f.title or f.key for f in r.accepted],
            "findings": [f.title or f.key for f in r.findings],
            "external_access": r.stats.get("external_access"),
            "ip_ban_enabled": r.stats.get("ip_ban_enabled"),
            "raw_findings": [f.as_dict() for f in r.findings],
        },
    ),
    AuditSensorDescription(
        key="findings",
        translation_key="findings",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda r: len(r.findings) if r.complete else None,
        attrs_fn=lambda r: {
            severity: [f.title or f.key for f in r.findings if f.severity == severity]
            for severity in ("critical", "high", "medium", "low")
        },
    ),
    AuditSensorDescription(
        key="failed_logins_24h",
        translation_key="failed_logins_24h",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda r: r.stats.get("failed_logins_24h", 0),
        attrs_fn=lambda r: {"by_ip": r.stats.get("failed_login_ips", {})},
    ),
    AuditSensorDescription(
        key="banned_ips",
        translation_key="banned_ips",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda r: r.stats.get("banned_ips", 0),
    ),
    AuditSensorDescription(
        key="long_lived_tokens",
        translation_key="long_lived_tokens",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda r: r.stats.get("long_lived_tokens", 0),
        attrs_fn=lambda r: {"stale": r.stats.get("stale_tokens", 0)},
    ),
    AuditSensorDescription(
        key="admins",
        translation_key="admins",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda r: r.stats.get("admins", 0),
        attrs_fn=lambda r: {
            "users": r.stats.get("users", 0),
            "admins_without_mfa": r.stats.get("admins_without_mfa", 0),
            "users_without_mfa": r.stats.get("users_without_mfa", 0),
        },
    ),
    AuditSensorDescription(
        key="custom_integrations",
        translation_key="custom_integrations",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda r: r.stats.get("custom_integrations", 0),
    ),
    AuditSensorDescription(
        key="latest_backup",
        translation_key="latest_backup",
        device_class=SensorDeviceClass.TIMESTAMP,
        value_fn=lambda r: dt_util.parse_datetime(r.stats["latest_backup"])
        if r.stats.get("latest_backup")
        else None,
    ),
    AuditSensorDescription(
        key="ssl_days_left",
        translation_key="ssl_days_left",
        native_unit_of_measurement="d",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda r: r.stats.get("ssl_days_left"),
    ),
    AuditSensorDescription(
        key="last_audit",
        translation_key="last_audit",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda r: r.checked_at if r.complete else None,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SecurityAuditConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up sensors."""
    coordinator = entry.runtime_data
    async_add_entities(AuditSensor(coordinator, d) for d in SENSORS)


class AuditSensor(SecurityAuditEntity, SensorEntity):
    """A Security Audit sensor."""

    entity_description: AuditSensorDescription

    @property
    def native_value(self) -> Any:
        return self.entity_description.value_fn(self.coordinator.data)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        if self.entity_description.attrs_fn is None:
            return None
        return self.entity_description.attrs_fn(self.coordinator.data)
