"""Repairs: every finding can be accepted as a known risk."""

from __future__ import annotations

from typing import Any

try:  # Home Assistant 2026.x replaced voluptuous with probatio
    import probatio as vol
except ImportError:  # older Home Assistant
    import voluptuous as vol

from homeassistant.components.repairs import RepairsFlow
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers.selector import DateSelector, TextSelector
from homeassistant.util import dt as dt_util

from .const import ATTR_NOTE, ATTR_UNTIL, DOMAIN
from .coordinator import SecurityAuditCoordinator

ACCEPT_FIELDS = {vol.Optional(ATTR_NOTE): TextSelector(), vol.Optional(ATTR_UNTIL): DateSelector()}


def until_error(user_input: dict[str, Any]) -> dict[str, str]:
    """An end date in the past would be over before it began."""
    until = user_input.get(ATTR_UNTIL)
    if until and str(until) < dt_util.now().date().isoformat():
        return {ATTR_UNTIL: "until_past"}
    return {}


class AcceptRiskFlow(RepairsFlow):
    """Explains the finding and offers to accept it."""

    def __init__(self, coordinator: SecurityAuditCoordinator | None, key: str) -> None:
        self._coordinator = coordinator
        self._key = key

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> Any:
        """The explanation, with "accept" as the only choice."""
        finding = self._coordinator.data.get(self._key) if self._coordinator else None
        if finding is None:
            return self.async_abort(reason="gone")
        return self.async_show_menu(
            step_id="init", menu_options=["accept"], description_placeholders=finding.placeholders
        )

    async def async_step_accept(self, user_input: dict[str, Any] | None = None) -> Any:
        """Ask for a note and an optional last day."""
        errors: dict[str, str] = {}
        if user_input is not None and not (errors := until_error(user_input)):
            if not await self._coordinator.async_accept(
                self._key, user_input.get(ATTR_NOTE, ""), user_input.get(ATTR_UNTIL)
            ):
                return self.async_abort(reason="gone")
            return self.async_create_entry(data={})
        return self.async_show_form(
            step_id="accept",
            data_schema=self.add_suggested_values_to_schema(vol.Schema(ACCEPT_FIELDS), user_input),
            errors=errors,
        )


async def async_create_fix_flow(
    hass: HomeAssistant, issue_id: str, data: dict[str, str | int | float | None] | None
) -> RepairsFlow:
    """Create the flow for one finding (issue ids are finding keys)."""
    for entry in hass.config_entries.async_entries(DOMAIN):
        if entry.state is ConfigEntryState.LOADED:
            return AcceptRiskFlow(entry.runtime_data, issue_id)
    return AcceptRiskFlow(None, issue_id)
