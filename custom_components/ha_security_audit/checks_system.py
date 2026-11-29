"""Checks against the Supervisor (apps, SSH) and the backup manager."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from .const import (
    BACKUP_MAX_AGE_DAYS,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SSH_APP_SLUGS,
)

# Imported lazily to keep the integration loadable on installs without them.
Finding = Any


def _join(items: list[str], limit: int = 10) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" (+{len(items) - limit})"


def _value(obj: Any, name: str, default: Any = None) -> Any:
    """Read a field from an aiohasupervisor model or a dict."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


async def async_check_apps(
    hass: HomeAssistant, findings: list, stats: dict[str, Any], make: Any
) -> None:
    """Check installed Supervisor apps for weakened isolation and SSH exposure."""
    if "hassio" not in hass.config.components:
        return

    from homeassistant.components.hassio import (  # noqa: PLC0415
        get_supervisor_client,
    )

    client = get_supervisor_client(hass)
    installed = await client.addons.list()

    unprotected: list[str] = []
    elevated: list[str] = []
    no_apparmor: list[str] = []

    for addon in installed:
        slug = _value(addon, "slug")
        try:
            info = await client.addons.addon_info(slug)
        except Exception:  # noqa: BLE001 - one broken app must not stop the audit
            continue
        name = _value(info, "name", slug)

        if _value(info, "protected", True) is False:
            unprotected.append(name)

        flags = [
            label
            for attr, label in (
                ("full_access", "full_access"),
                ("docker_api", "docker_api"),
                ("host_pid", "host_pid"),
            )
            if _value(info, attr, False)
        ]
        if flags:
            elevated.append(f"{name} ({', '.join(flags)})")

        if str(_enum_value(_value(info, "apparmor", ""))).lower() == "disable":
            no_apparmor.append(name)

        if slug in SSH_APP_SLUGS:
            _check_ssh(info, name, findings, make)

    stats["apps"] = len(installed)
    if unprotected:
        findings.append(
            make("app_protection_disabled", SEVERITY_HIGH, {"apps": _join(unprotected)})
        )
    if elevated:
        findings.append(
            make("app_elevated", SEVERITY_MEDIUM, {"apps": _join(elevated)})
        )
    if no_apparmor:
        findings.append(
            make("app_apparmor_disabled", SEVERITY_LOW, {"apps": _join(no_apparmor)})
        )


def _check_ssh(info: Any, name: str, findings: list, make: Any) -> None:
    """Check the SSH app: password login and an open port."""
    if str(_enum_value(_value(info, "state", ""))).lower() != "started":
        return

    options: dict[str, Any] = _value(info, "options", {}) or {}
    # Official app keeps options at top level; the community app nests them.
    ssh_opts = options.get("ssh", options) if isinstance(options, dict) else {}
    password = ssh_opts.get("password") or ""
    keys = ssh_opts.get("authorized_keys") or []

    network = _value(info, "network", None) or {}
    port = network.get("22/tcp")
    port_open = port is not None

    if password:
        findings.append(
            make(
                "ssh_password",
                SEVERITY_HIGH if port_open else SEVERITY_MEDIUM,
                {"app": name, "port": str(port) if port_open else "-"},
            )
        )
    elif port_open and keys:
        findings.append(
            make("ssh_port_open", SEVERITY_LOW, {"app": name, "port": str(port)})
        )


async def async_check_backups(
    hass: HomeAssistant, findings: list, stats: dict[str, Any], make: Any
) -> None:
    """Check backup age, encryption and off-site storage."""
    if "backup" not in hass.config.components:
        return

    from homeassistant.components.backup.const import DATA_MANAGER  # noqa: PLC0415

    manager = hass.data.get(DATA_MANAGER)
    if manager is None:
        return

    backups, _errors = await manager.async_get_backups()
    latest = None
    for backup in backups.values():
        parsed = dt_util.parse_datetime(_value(backup, "date", "") or "")
        if parsed and (latest is None or parsed > latest):
            latest = parsed

    config = manager.config.data.create_backup
    agent_ids: list[str] = list(config.agent_ids or [])
    local_agents = set(getattr(manager, "local_backup_agents", {}) or {})

    stats["backups"] = len(backups)
    stats["latest_backup"] = latest.isoformat() if latest else None

    if latest is None:
        findings.append(make("no_backup", SEVERITY_HIGH, {}))
    else:
        age = dt_util.utcnow() - latest
        if age > timedelta(days=BACKUP_MAX_AGE_DAYS):
            findings.append(
                make(
                    "backup_old",
                    SEVERITY_MEDIUM,
                    {"days": str(age.days), "max_days": str(BACKUP_MAX_AGE_DAYS)},
                )
            )

    if agent_ids and config.password is None:
        findings.append(make("backup_unencrypted", SEVERITY_MEDIUM, {}))

    if not agent_ids or all(agent in local_agents for agent in agent_ids):
        findings.append(make("backup_not_offsite", SEVERITY_MEDIUM, {}))
