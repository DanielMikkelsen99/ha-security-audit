"""Constants for the Security Audit integration."""

from __future__ import annotations

import logging

DOMAIN = "ha_security_audit"
LOGGER = logging.getLogger(__package__)

CONF_SCAN_INTERVAL = "scan_interval_hours"
CONF_STALE_TOKEN_DAYS = "stale_token_days"
CONF_FAILED_LOGIN_THRESHOLD = "failed_login_threshold"
CONF_CREATE_REPAIRS = "create_repairs"

DEFAULT_SCAN_INTERVAL = 6
DEFAULT_STALE_TOKEN_DAYS = 90
DEFAULT_FAILED_LOGIN_THRESHOLD = 10
DEFAULT_CREATE_REPAIRS = True

EVENT_FAILED_LOGIN = f"{DOMAIN}_failed_login"

# Logger used by Home Assistant's HTTP ban middleware for failed logins.
BAN_LOGGER = "homeassistant.components.http.ban"
FAILED_LOGIN_MARKER = "invalid authentication"

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"

SEVERITY_WEIGHTS: dict[str, int] = {
    SEVERITY_CRITICAL: 25,
    SEVERITY_HIGH: 15,
    SEVERITY_MEDIUM: 8,
    SEVERITY_LOW: 3,
}

# Severities that are surfaced as Repairs issues.
REPAIR_SEVERITIES = {SEVERITY_CRITICAL, SEVERITY_HIGH}

CORE_UPDATE_ENTITIES = {
    "update.home_assistant_core_update",
    "update.home_assistant_operating_system_update",
    "update.home_assistant_supervisor_update",
}
