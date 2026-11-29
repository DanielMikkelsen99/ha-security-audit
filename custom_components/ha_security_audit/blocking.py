"""Block and unblock IP addresses using Home Assistant's own IP ban list."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address
import os
from typing import Any

import yaml

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError

from .const import IP_BANS_FILE, LOGGER


class BlockError(HomeAssistantError):
    """Raised when an IP cannot be blocked or unblocked."""


def get_ban_manager(hass: HomeAssistant) -> Any | None:
    """Return HA's IpBanManager, or None if `ip_ban_enabled` is off."""
    try:
        from homeassistant.components.http.ban import (  # noqa: PLC0415
            KEY_BAN_MANAGER,
        )

        return hass.http.app.get(KEY_BAN_MANAGER)
    except Exception:  # noqa: BLE001 - internal API changed or http not loaded
        return None


def can_block(hass: HomeAssistant) -> bool:
    """Return True if IPs can be blocked right now."""
    return get_ban_manager(hass) is not None


def parse_ip(value: str) -> IPv4Address | IPv6Address:
    """Parse and validate an IP address."""
    try:
        return ip_address(value.strip())
    except ValueError as err:
        raise BlockError(f"'{value}' is not a valid IP address") from err


def _validate_blockable(
    hass: HomeAssistant, addr: IPv4Address | IPv6Address
) -> None:
    """Refuse addresses that would lock everybody out."""
    if addr.is_loopback or addr.is_unspecified:
        raise BlockError(f"Refusing to block {addr}: loopback/unspecified address")
    for network in getattr(hass.http, "trusted_proxies", None) or []:
        if addr in network:
            raise BlockError(
                f"Refusing to block {addr}: it is a trusted proxy, blocking it "
                "would block all traffic through the proxy"
            )


async def async_block_ip(hass: HomeAssistant, value: str) -> bool:
    """Ban an IP immediately. Returns False if it was already banned."""
    addr = parse_ip(value)
    _validate_blockable(hass, addr)

    manager = get_ban_manager(hass)
    if manager is None:
        raise BlockError(
            "IP ban is not enabled. Add `ip_ban_enabled: true` under `http:` in "
            "configuration.yaml and restart Home Assistant"
        )

    if addr in manager.ip_bans_lookup:
        return False

    await manager.async_add_ban(addr)
    LOGGER.warning("Blocked IP %s via Security Audit", addr)
    return True


def _remove_from_file(path: str, ip: str) -> bool:
    if not os.path.isfile(path):
        return False
    with open(path, encoding="utf-8") as file:
        data = yaml.safe_load(file) or {}
    if not isinstance(data, dict) or ip not in data:
        return False
    del data[ip]
    with open(path, "w", encoding="utf-8") as file:
        if data:
            yaml.safe_dump(data, file, default_flow_style=False)
    return True


async def async_unblock_ip(hass: HomeAssistant, value: str) -> bool:
    """Remove an IP ban. Returns False if the IP was not banned."""
    addr = parse_ip(value)
    manager = get_ban_manager(hass)
    removed_live = bool(manager and manager.ip_bans_lookup.pop(addr, None))
    removed_file = await hass.async_add_executor_job(
        _remove_from_file, hass.config.path(IP_BANS_FILE), str(addr)
    )
    if removed_live or removed_file:
        LOGGER.warning("Unblocked IP %s via Security Audit", addr)
    return removed_live or removed_file
