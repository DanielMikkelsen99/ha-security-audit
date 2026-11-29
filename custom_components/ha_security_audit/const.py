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

CONF_NOTIFY_SERVICE = "notify_service"
CONF_IP_THRESHOLD = "ip_threshold"
CONF_IP_WINDOW = "ip_window_minutes"
CONF_NOTIFY_NEW_LOGINS = "notify_new_logins"
CONF_ONLINE_CHECKS = "online_checks"
CONF_ALERT_NEW_NETWORKS = "alert_new_networks"
CONF_TRUSTED_LOGIN_NETWORKS = "trusted_login_networks"

DEFAULT_IP_THRESHOLD = 5
DEFAULT_IP_WINDOW = 15
DEFAULT_NOTIFY_NEW_LOGINS = True
DEFAULT_ONLINE_CHECKS = True
DEFAULT_ALERT_NEW_NETWORKS = False

EVENT_FAILED_LOGIN = f"{DOMAIN}_failed_login"
EVENT_IP_THRESHOLD = f"{DOMAIN}_ip_threshold"
EVENT_IP_BLOCKED = f"{DOMAIN}_ip_blocked"
EVENT_NEW_LOGIN = f"{DOMAIN}_new_login"

# Actionable notification identifiers (mobile_app). The IP is appended.
ACTION_BLOCK_PREFIX = "SECAUDIT_BLOCK_"
ACTION_IGNORE_PREFIX = "SECAUDIT_IGNORE_"
MOBILE_APP_ACTION_EVENT = "mobile_app_notification_action"

SERVICE_BLOCK_IP = "block_ip"
SERVICE_UNBLOCK_IP = "unblock_ip"
ATTR_IP = "ip"

IP_BANS_FILE = "ip_bans.yaml"

# Logger used by Home Assistant's HTTP ban middleware for failed logins.
# Message format: "Login attempt or request with invalid authentication from
# <host> (<ip>). Requested URL: '<url>'. (<user agent>)"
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

# Severities that are surfaced as Repairs issues (all of them, so every
# finding can be read and acted on from Settings -> Repairs).
REPAIR_SEVERITIES = {SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW}

CORE_UPDATE_ENTITIES = {
    "update.home_assistant_core_update",
    "update.home_assistant_operating_system_update",
    "update.home_assistant_supervisor_update",
}

SEVERITY_ORDER = [SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW]

LOCAL_TEXTS: dict[str, dict[str, str]] = {
    "en": {
        "ok": "No problems found.",
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    },
    "da": {
        "ok": "Ingen problemer fundet.",
        "critical": "Kritisk",
        "high": "Høj",
        "medium": "Middel",
        "low": "Lav",
    },
}


def local_texts(language: str | None) -> dict[str, str]:
    """Return UI texts for the given HA language."""
    return LOCAL_TEXTS.get((language or "en").split("-")[0], LOCAL_TEXTS["en"])

# ---- Extended checks -------------------------------------------------------
SSH_APP_SLUGS = {"core_ssh", "a0d7b954_ssh"}
BACKUP_MAX_AGE_DAYS = 7
STALE_DEVICE_DAYS = 30
UNMAINTAINED_DAYS = 365
SSL_WARN_DAYS = 14
GITHUB_CACHE_HOURS = 24

SECURE_DOMAINS = {"lock", "alarm_control_panel", "cover"}
SECURE_COVER_CLASSES = {"garage", "gate", "door"}

# YAML keys whose values should live in secrets.yaml.
SECRET_KEYS = (
    "password",
    "passwd",
    "api_key",
    "apikey",
    "api_token",
    "access_token",
    "token",
    "secret",
    "client_secret",
    "private_key",
    "api_password",
)
