"""Config flow for the Security Audit integration."""

from __future__ import annotations

from typing import Any

try:  # Home Assistant 2026.x replaced voluptuous with probatio
    import probatio as vol
except ImportError:  # older Home Assistant
    import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
)

from .const import (
    CONF_CREATE_REPAIRS,
    CONF_FAILED_LOGIN_THRESHOLD,
    CONF_IP_THRESHOLD,
    CONF_IP_WINDOW,
    CONF_ALERT_NEW_NETWORKS,
    CONF_NOTIFY_NEW_LOGINS,
    CONF_NOTIFY_SERVICE,
    CONF_ONLINE_CHECKS,
    CONF_SCAN_INTERVAL,
    CONF_STALE_TOKEN_DAYS,
    CONF_TRUSTED_LOGIN_NETWORKS,
    DEFAULT_ALERT_NEW_NETWORKS,
    DEFAULT_CREATE_REPAIRS,
    DEFAULT_FAILED_LOGIN_THRESHOLD,
    DEFAULT_IP_THRESHOLD,
    DEFAULT_IP_WINDOW,
    DEFAULT_NOTIFY_NEW_LOGINS,
    DEFAULT_ONLINE_CHECKS,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_STALE_TOKEN_DAYS,
    DOMAIN,
)


def _number(minimum: int, maximum: int, unit: str | None = None) -> NumberSelector:
    config = NumberSelectorConfig(
        min=minimum, max=maximum, step=1, mode=NumberSelectorMode.BOX
    )
    if unit:  # unit_of_measurement must be a string when present, never None
        config["unit_of_measurement"] = unit
    return NumberSelector(config)


_EXCLUDED_NOTIFY = {"notify", "send_message", "persistent_notification"}


def _options_schema(notify_services: list[str]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Optional(CONF_NOTIFY_SERVICE): SelectSelector(
                SelectSelectorConfig(
                    options=notify_services,
                    custom_value=True,
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_NOTIFY_NEW_LOGINS, default=DEFAULT_NOTIFY_NEW_LOGINS
            ): BooleanSelector(),
            vol.Required(
                CONF_ALERT_NEW_NETWORKS, default=DEFAULT_ALERT_NEW_NETWORKS
            ): BooleanSelector(),
            vol.Optional(CONF_TRUSTED_LOGIN_NETWORKS): TextSelector(
                TextSelectorConfig(multiline=True)
            ),
            vol.Required(CONF_IP_THRESHOLD, default=DEFAULT_IP_THRESHOLD): _number(1, 100),
            vol.Required(CONF_IP_WINDOW, default=DEFAULT_IP_WINDOW): _number(1, 1440, "min"),
            vol.Required(CONF_SCAN_INTERVAL, default=DEFAULT_SCAN_INTERVAL): _number(1, 168, "h"),
            vol.Required(CONF_STALE_TOKEN_DAYS, default=DEFAULT_STALE_TOKEN_DAYS): _number(7, 730, "d"),
            vol.Required(
                CONF_FAILED_LOGIN_THRESHOLD, default=DEFAULT_FAILED_LOGIN_THRESHOLD
            ): _number(1, 1000),
            vol.Required(CONF_ONLINE_CHECKS, default=DEFAULT_ONLINE_CHECKS): BooleanSelector(),
            vol.Required(CONF_CREATE_REPAIRS, default=DEFAULT_CREATE_REPAIRS): BooleanSelector(),
        }
    )


class SecurityAuditConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle the initial setup."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Confirm setup."""
        if user_input is not None:
            return self.async_create_entry(title="Security Audit", data={})
        return self.async_show_form(step_id="user")

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Return the options flow."""
        return SecurityAuditOptionsFlow()


class SecurityAuditOptionsFlow(OptionsFlow):
    """Handle options."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage the options."""
        if user_input is not None:
            data = {
                key: int(value) if isinstance(value, float) else value
                for key, value in user_input.items()
            }
            return self.async_create_entry(data=data)

        notify_services = sorted(
            f"notify.{name}"
            for name in self.hass.services.async_services_for_domain("notify")
            if name not in _EXCLUDED_NOTIFY
        )
        return self.async_show_form(
            step_id="init",
            data_schema=self.add_suggested_values_to_schema(
                _options_schema(notify_services), self.config_entry.options
            ),
        )
