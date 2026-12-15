"""Binary sensors (problem flags) for the Security Audit integration."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import CHECK_FINDINGS, SEVERITY_ORDER, local_texts
from .coordinator import SecurityAuditConfigEntry
from .entity import SecurityAuditEntity


BINARY_SENSORS: tuple[BinarySensorEntityDescription, ...] = tuple(
    BinarySensorEntityDescription(key=key, translation_key=key) for key in CHECK_FINDINGS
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

    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    @property
    def is_on(self) -> bool | None:
        """On = problem, off = checked and fine, None (unknown) = not checked."""
        return self.coordinator.data.problem(self.entity_description.key)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        matches = [
            f
            for f in self.coordinator.data.findings
            if f.key in CHECK_FINDINGS[self.entity_description.key]
        ]
        if not matches:
            texts = local_texts(self.hass.config.language)
            reason = self.coordinator.data.unchecked.get(self.entity_description.key)
            lines = [texts[reason]] if reason else []
            for f in self.coordinator.data.accepted:
                if f.key not in CHECK_FINDINGS[self.entity_description.key]:
                    continue
                line = texts["accepted"].format(title=f.title)
                if f.decision["until"]:
                    line += f" ({texts['until'].format(date=f.decision['until'])})"
                if f.decision["note"]:
                    line += f" – {f.decision['note']}"
                lines.append(line)
            return {"details": "\n\n".join(lines) or texts["ok"]}
        worst = min(matches, key=lambda f: SEVERITY_ORDER.index(f.severity))
        return {
            "severity": worst.severity,
            "problem": "\n".join(f.title for f in matches),
            "details": "\n\n".join(f.description for f in matches if f.description),
        }
