"""Detect logins from new devices or new public IP addresses."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import timedelta
from ipaddress import ip_address
from typing import Any

from homeassistant.auth.models import TOKEN_TYPE_NORMAL
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store

from .const import DOMAIN, EVENT_NEW_LOGIN, LOGGER

STORAGE_VERSION = 1
CHECK_INTERVAL = timedelta(seconds=60)
MAX_IPS_PER_USER = 50


def is_public_ip(value: str | None) -> bool:
    """Return True for a routable public IP address."""
    if not value:
        return False
    try:
        addr = ip_address(value)
    except ValueError:
        return False
    return addr.is_global


class LoginMonitor:
    """Polls refresh tokens and reports new devices / new public IPs."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry_id: str,
        on_new_login: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        self.hass = hass
        self._store: Store[dict[str, Any]] = Store(
            hass, STORAGE_VERSION, f"{DOMAIN}.{entry_id}.logins"
        )
        self._on_new_login = on_new_login
        self._tokens: set[str] = set()
        self._ips: dict[str, list[str]] = {}
        self._unsub: CALLBACK_TYPE | None = None
        self._baseline = False

    async def async_start(self) -> None:
        data = await self._store.async_load()
        if data:
            self._tokens = set(data.get("tokens", []))
            self._ips = {k: list(v) for k, v in data.get("ips", {}).items()}
            self._baseline = True
        await self._async_check()
        self._unsub = async_track_time_interval(
            self.hass, self._async_tick, CHECK_INTERVAL
        )

    @callback
    def async_stop(self) -> None:
        if self._unsub:
            self._unsub()
            self._unsub = None

    async def _async_tick(self, _now: Any) -> None:
        await self._async_check()

    async def _async_check(self) -> None:
        changed = False
        events: list[dict[str, Any]] = []
        for user in await self.hass.auth.async_get_users():
            if user.system_generated or not user.is_active:
                continue
            known_ips = self._ips.setdefault(user.id, [])
            for token in user.refresh_tokens.values():
                if token.token_type != TOKEN_TYPE_NORMAL:
                    continue
                ip = token.last_used_ip
                new_device = token.id not in self._tokens
                new_ip = bool(ip) and ip not in known_ips
                if new_device:
                    self._tokens.add(token.id)
                    changed = True
                if new_ip:
                    known_ips.append(ip)
                    del known_ips[:-MAX_IPS_PER_USER]
                    changed = True
                if self._baseline and (new_device or (new_ip and is_public_ip(ip))):
                    events.append(
                        {
                            "user": user.name or user.id,
                            "client": token.client_name or token.client_id or "?",
                            "ip": ip or "",
                            "new_device": new_device,
                            "new_ip": new_ip,
                            "public_ip": is_public_ip(ip),
                        }
                    )

        # Forget tokens that no longer exist so the store does not grow forever.
        live = {
            token.id
            for user in await self.hass.auth.async_get_users()
            for token in user.refresh_tokens.values()
        }
        if self._tokens - live:
            self._tokens &= live
            changed = True

        if changed:
            self._store.async_delay_save(self._data, 5)
        if not self._baseline:
            # First ever run: remember everything, alert on nothing.
            self._baseline = True
            self._store.async_delay_save(self._data, 1)
            return

        for event in events:
            self.hass.bus.async_fire(EVENT_NEW_LOGIN, event)
            try:
                await self._on_new_login(event)
            except Exception as err:  # noqa: BLE001
                LOGGER.error("New-login notification failed: %s", err)

    @callback
    def _data(self) -> dict[str, Any]:
        return {"tokens": sorted(self._tokens), "ips": self._ips}
