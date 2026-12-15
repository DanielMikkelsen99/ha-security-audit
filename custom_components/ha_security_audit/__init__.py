"""Security Audit integration for Home Assistant."""

from __future__ import annotations

try:  # Home Assistant 2026.x replaced voluptuous with probatio
    import probatio as vol
except ImportError:  # older Home Assistant
    import voluptuous as vol

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall, callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.typing import ConfigType
from homeassistant.loader import async_get_integration

from .blocking import async_block_ip, async_unblock_ip
from .const import ATTR_IP, DOMAIN, EVENT_IP_BLOCKED, SERVICE_BLOCK_IP, SERVICE_UNBLOCK_IP
from .coordinator import SecurityAuditConfigEntry, SecurityAuditCoordinator, decisions_store, github_store

PLATFORMS = [Platform.BINARY_SENSOR, Platform.BUTTON, Platform.SENSOR]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
SERVICE_SCHEMA = vol.Schema({vol.Required(ATTR_IP): cv.string})


async def _async_refresh_all(hass: HomeAssistant) -> None:
    for entry in hass.config_entries.async_entries(DOMAIN):
        if entry.state is ConfigEntryState.LOADED:
            await entry.runtime_data.async_request_refresh()


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register services."""

    async def _block(call: ServiceCall) -> None:
        ip = call.data[ATTR_IP]
        if await async_block_ip(hass, ip):
            hass.bus.async_fire(EVENT_IP_BLOCKED, {"ip": ip, "source": "service"})
        await _async_refresh_all(hass)

    async def _unblock(call: ServiceCall) -> None:
        await async_unblock_ip(hass, call.data[ATTR_IP])
        await _async_refresh_all(hass)

    hass.services.async_register(DOMAIN, SERVICE_BLOCK_IP, _block, schema=SERVICE_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_UNBLOCK_IP, _unblock, schema=SERVICE_SCHEMA)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: SecurityAuditConfigEntry) -> bool:
    """Set up Security Audit from a config entry."""
    integration = await async_get_integration(hass, DOMAIN)
    coordinator = SecurityAuditCoordinator(hass, entry, str(integration.version))
    entry.runtime_data = coordinator
    coordinator.start_monitoring()
    entry.async_on_unload(coordinator.stop_monitoring)
    entry.async_on_unload(coordinator.clear_repairs)

    await coordinator.async_load_decisions()
    await coordinator.async_config_entry_first_refresh()
    await coordinator.async_start_login_monitor()

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # The first audit only runs the quick, local checks. The full audit (network,
    # Supervisor, backups, other integrations' entities) runs in the background
    # once Home Assistant has started, so it never delays startup.
    @callback
    def _run_full_audit(_hass: HomeAssistant) -> None:
        coordinator.started = True
        entry.async_create_background_task(hass, coordinator.async_refresh(), f"{DOMAIN} full audit")

    entry.async_on_unload(async_at_started(hass, _run_full_audit))
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: SecurityAuditConfigEntry) -> bool:
    """Unload a config entry."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: SecurityAuditConfigEntry) -> None:
    """Delete what is stored when the integration is removed."""
    await decisions_store(hass, entry.entry_id).async_remove()
    await github_store(hass, entry.entry_id).async_remove()


async def _async_update_listener(
    hass: HomeAssistant, entry: SecurityAuditConfigEntry
) -> None:
    """Reload when options change."""
    await hass.config_entries.async_reload(entry.entry_id)
