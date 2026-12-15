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
CONF_NOTIFY_FINDINGS = "notify_new_findings"
CONF_TRUSTED_LOGIN_NETWORKS = "trusted_login_networks"

DEFAULT_IP_THRESHOLD = 5
DEFAULT_IP_WINDOW = 15
DEFAULT_NOTIFY_NEW_LOGINS = True
DEFAULT_NOTIFY_FINDINGS = True
DEFAULT_ONLINE_CHECKS = True
DEFAULT_ALERT_NEW_NETWORKS = False

EVENT_FAILED_LOGIN = f"{DOMAIN}_failed_login"
EVENT_IP_THRESHOLD = f"{DOMAIN}_ip_threshold"
EVENT_IP_BLOCKED = f"{DOMAIN}_ip_blocked"
EVENT_NEW_LOGIN = f"{DOMAIN}_new_login"
EVENT_NEW_FINDINGS = f"{DOMAIN}_new_findings"

# Findings that never send the "new finding" notification: failed logins have their own
# alert, and Home Assistant already tells about updates.
QUIET_FINDINGS = {"failed_logins", "core_update_pending", "updates_pending"}

# Actionable notification identifiers (mobile_app). The IP is appended.
ACTION_BLOCK_PREFIX = "SECAUDIT_BLOCK_"
ACTION_IGNORE_PREFIX = "SECAUDIT_IGNORE_"
MOBILE_APP_ACTION_EVENT = "mobile_app_notification_action"

SERVICE_BLOCK_IP = "block_ip"
SERVICE_UNBLOCK_IP = "unblock_ip"
ATTR_IP = "ip"
ATTR_NOTE = "note"
ATTR_UNTIL = "until"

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
        "accepted": "Accepted risk: {title}",
        "until": "until {date}",
        "pending": "Not checked yet. The check runs once Home Assistant has started.",
        "failed": "Not checked: the check could not be completed. It is tried again automatically.",
        "offline": "Not checked: online checks are turned off under Configure.",
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    },
    "da": {
        "ok": "Ingen problemer fundet.",
        "accepted": "Accepteret risiko: {title}",
        "until": "til og med {date}",
        "pending": "Ikke tjekket endnu. Tjekket køres, når Home Assistant er startet.",
        "failed": "Ikke tjekket: tjekket kunne ikke gennemføres. Det prøves automatisk igen.",
        "offline": "Ikke tjekket: online-tjek er slået fra under Konfigurer.",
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
# When GitHub does not answer, an older answer still counts for this long.
GITHUB_MAX_STALE_DAYS = 7
# When GitHub did not answer, try again sooner than the normal interval.
RETRY_MINUTES = 30

# Why a check has no answer (see AuditResult.unchecked).
UNCHECKED_PENDING = "pending"
UNCHECKED_FAILED = "failed"
UNCHECKED_OFFLINE = "offline"

# Findings behind each binary sensor (the problem flags).
CHECK_FINDINGS: dict[str, tuple[str, ...]] = {
    "mfa_missing": ("admin_without_mfa", "user_without_mfa"),
    "insecure_auth_provider": ("legacy_api_password", "trusted_networks_bypass", "trusted_networks"),
    "external_without_https": ("external_without_https",),
    "ip_ban_disabled": ("ip_ban_disabled",),
    "stale_tokens": ("stale_tokens",),
    "failed_logins": ("failed_logins",),
    "updates_pending": ("core_update_pending", "updates_pending"),
    "apps_insecure": ("app_protection_disabled", "app_elevated", "app_apparmor_disabled"),
    "ssh_insecure": ("ssh_password", "ssh_port_open"),
    "backup_problem": ("no_backup", "backup_old", "backup_unencrypted", "backup_not_offsite"),
    "vulnerabilities": ("core_vulnerable", "integration_vulnerable"),
    "unmaintained_integrations": ("integration_archived", "integration_unmaintained"),
    "proxy_misconfigured": ("trusted_proxies_broad",),
    "public_webhooks": ("public_webhooks", "integration_webhooks"),
    "exposed_secure_entities": ("exposed_secure_entities",),
    "stale_devices": ("stale_devices",),
    "plaintext_secrets": ("plaintext_secrets",),
    "inactive_users": ("inactive_users",),
    "ssl_certificate": ("ssl_invalid", "ssl_expired", "ssl_expiring"),
}

# Integrations whose webhook must be reachable from outside to work at all, and whose
# traffic Home Assistant itself secures.
EXPECTED_WEBHOOKS = {"mobile_app"}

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
