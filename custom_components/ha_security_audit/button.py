"""Button to run the audit on demand."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity, ButtonEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import SecurityAuditConfigEntry
from .entity import SecurityAuditEntity

RUN_AUDIT = ButtonEntityDescription(key="run_audit", translation_key="run_audit")


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SecurityAuditConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the button."""
    async_add_entities([RunAuditButton(entry.runtime_data, RUN_AUDIT)])


class RunAuditButton(SecurityAuditEntity, ButtonEntity):
    """Runs the security audit immediately."""

    async def async_press(self) -> None:
        await self.coordinator.async_refresh()
