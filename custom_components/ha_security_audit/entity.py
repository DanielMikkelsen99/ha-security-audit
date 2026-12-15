"""Base entity for the Security Audit integration."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity import EntityDescription
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import SecurityAuditCoordinator


class SecurityAuditEntity(CoordinatorEntity[SecurityAuditCoordinator]):
    """Common base for all entities."""

    _attr_has_entity_name = True

    def __init__(
        self, coordinator: SecurityAuditCoordinator, description: EntityDescription
    ) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        entry_id = coordinator.config_entry.entry_id
        self._attr_unique_id = f"{entry_id}_{description.key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry_id)},
            name="Security Audit",
            manufacturer="Security Audit",
            entry_type=DeviceEntryType.SERVICE,
            sw_version=coordinator.version,
        )
