# Security Audit for Home Assistant

A custom integration that continuously audits your Home Assistant instance for common security weaknesses and reports them as a **security score**, sensors, and **Repairs** issues.

## What it checks

| Check | Severity |
|---|---|
| `legacy_api_password` auth provider enabled | Critical |
| External URL using plain `http://` | Critical |
| Administrators without 2FA (critical when reachable from outside) | Critical / High |
| `trusted_networks` with `allow_bypass_login` | High |
| Failed logins in the last 24 h (above threshold) | High |
| `trusted_networks` enabled | Medium |
| Users without 2FA while externally reachable | Medium |
| IP ban (`ip_ban_enabled`) off while externally reachable | Medium |
| Long-lived access tokens unused for N days | Medium |
| Core / OS / Supervisor update pending | Medium |
| More than two administrators | Low |
| Other updates pending | Low |

The score starts at 100 and deducts 25 / 15 / 8 / 3 points per critical / high / medium / low finding.

## Entities

- `sensor.security_audit_security_score`: 0–100 %, with all findings as attributes
- `sensor.security_audit_findings`, `…_failed_logins_24h`, `…_banned_ips`, `…_long_lived_tokens`, `…_administrators`, `…_custom_integrations`, `…_last_audit`
- Binary sensors (problem): MFA missing, insecure auth provider, external access without HTTPS, IP ban disabled, unused tokens, failed logins, updates pending
- Button: **Run audit**

## Failed login events

Every failed login fires the event `ha_security_audit_failed_login` with `ip`, `url` and `count_24h`:

```yaml
automation:
  - alias: Notify on failed login
    triggers:
      - trigger: event
        event_type: ha_security_audit_failed_login
    actions:
      - action: notify.mobile_app_my_phone
        data:
          title: "Failed Home Assistant login"
          message: "From {{ trigger.event.data.ip }} ({{ trigger.event.data.count_24h }} in 24 h)"
```

## Installation

**HACS:** add this repository as a custom repository (type *Integration*), install **Security Audit**, restart, then add it under *Settings → Devices & services*.

**Manual:** copy `custom_components/ha_security_audit` into your `config/custom_components/` folder and restart.

## Options

Audit interval (hours), how many days before a token counts as unused, the failed-login threshold, and whether to create Repairs issues.

## Notes

- Everything runs locally. Nothing is sent anywhere.
- IP ban detection uses an internal Home Assistant API. If that API changes, the check is skipped instead of failing.
- Failed logins are counted from the moment the integration starts, so the count resets after a restart.
