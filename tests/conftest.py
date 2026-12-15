"""Lets the integration's modules be imported without Home Assistant installed.

Only the few names they import at module level are stubbed; the tests call the
checks with small fake `hass` objects.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _mod(name: str, **attrs):
    m = sys.modules.get(name) or types.ModuleType(name)
    m.__dict__.update(attrs)
    sys.modules[name] = m
    parent, _, child = name.rpartition(".")
    if parent:
        setattr(_mod(parent), child, m)
    return m


class _HomeAssistantError(Exception):
    pass


def _callback(func):
    return func


_mod("homeassistant")
_mod("homeassistant.core", HomeAssistant=object, CoreState=types.SimpleNamespace(running="RUNNING"), CALLBACK_TYPE=object, callback=_callback, ServiceCall=object)
_mod("homeassistant.exceptions", HomeAssistantError=_HomeAssistantError)
_mod("homeassistant.auth")
_mod("homeassistant.auth.models", TOKEN_TYPE_LONG_LIVED_ACCESS_TOKEN="long_lived_access_token", TOKEN_TYPE_NORMAL="normal")
_mod("homeassistant.loader", async_get_custom_components=None)
_mod("homeassistant.util")
_mod("homeassistant.util.dt", utcnow=lambda: _dt.datetime.now(_dt.timezone.utc), as_utc=lambda d: d, parse_datetime=_dt.datetime.fromisoformat)
_mod("homeassistant.config_entries", ConfigEntryState=types.SimpleNamespace(LOADED="loaded"), ConfigEntry=object)
_mod("homeassistant.helpers")
_mod("homeassistant.helpers.device_registry")
_mod("homeassistant.helpers.entity_registry")
_mod("homeassistant.helpers.event", async_track_time_interval=None)
_mod("homeassistant.helpers.storage", Store=object)
_mod("homeassistant.const", __version__="2026.12.2")
_mod("homeassistant.helpers.aiohttp_client", async_get_clientsession=None)
_mod("homeassistant.components")
_mod("homeassistant.components.automation")
_mod("homeassistant.components.automation.const", DATA_COMPONENT="automation_component")


class _Version(tuple):
    """Stand-in for AwesomeVersion: dotted numbers only."""

    valid = True

    def __new__(cls, value):
        return super().__new__(cls, [int(part) for part in value.split(".")])


_mod("awesomeversion", AwesomeVersion=_Version, AwesomeVersionException=ValueError)


class FakeHass:
    """Just enough of `hass` for the checks under test."""

    def __init__(self, config_dir: str = ".", trusted_proxies=None, ban_manager=None):
        self.config = types.SimpleNamespace(config_dir=config_dir, path=lambda *p: os.path.join(config_dir, *p), components=set(), external_url=None)
        self.http = types.SimpleNamespace(trusted_proxies=trusted_proxies or [], app={})
        self.data = {}
        self._ban_manager = ban_manager

    async def async_add_executor_job(self, func, *args):
        return func(*args)


def run(coro):
    return asyncio.run(coro)


def make(key, severity, placeholders=None):
    return types.SimpleNamespace(key=key, severity=severity, placeholders=placeholders or {})


# The package's __init__ sets up the whole integration (voluptuous, services …).
# Register the package without running it, so its modules can be tested alone.
_PKG = os.path.join(ROOT, "custom_components", "ha_security_audit")
_mod("custom_components").__path__ = [os.path.join(ROOT, "custom_components")]
_mod("custom_components.ha_security_audit").__path__ = [_PKG]
