<p align="center"><img src="images/logo.png" alt="Security Audit" width="380"></p>

# Security Audit for Home Assistant

A custom integration that continuously audits your Home Assistant instance for common security weaknesses and reports them as a **security score**, sensors, and **Repairs** issues (every finding shows up under *Settings → Repairs* with an explanation and how to fix it).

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
| **Apps (add-ons)** with Protection mode off | High |
| Apps with full access / Docker API / host PID | Medium |
| Apps with AppArmor disabled | Low |
| SSH app accepting password logins (high if the port is open) | High / Medium |
| SSH port open (keys only) | Low |
| No backups | High |
| Latest backup older than 7 days | Medium |
| Automatic backups unencrypted | Medium |
| Backups stored only on the HA machine | Medium |
| Home Assistant version with known security advisories (GitHub) | Critical |
| Custom integrations with known security advisories | High |
| Custom integrations archived on GitHub | Medium |
| Custom integrations not updated for a year | Low |
| `trusted_proxies` containing `0.0.0.0/0` or huge public ranges | High |
| Webhook triggers with `local_only: false` | Medium |
| Integrations with a webhook open to the internet (the Companion app is left out; the webhook id is never shown) | Low |
| Locks, alarms and garage doors exposed to Assist / Alexa / Google | Medium |
| Passwords/tokens written directly in YAML instead of `!secret` | Medium |
| Companion app devices inactive for 30 days | Low |
| Users that haven't logged in for N days | Low |
| External URL certificate invalid / expired / expiring within 14 days | High / Critical / Medium |

The score starts at 100 and deducts 25 / 15 / 8 / 3 points per critical / high / medium / low finding.

## Entities

- `sensor.security_audit_security_score`: 0–100 %, with all findings as attributes
- `sensor.security_audit_findings`, `…_failed_logins_24h` (with counts per IP), `…_banned_ips`, `…_long_lived_tokens`, `…_administrators`, `…_custom_integrations`, `…_last_audit`
- Binary sensors (problem): MFA missing, insecure auth provider, external access without HTTPS, IP ban disabled, unused tokens, failed logins, updates pending
- Button: **Run audit**

## Brute-force alerts with "Block IP"

When the same IP reaches a configurable number of failed logins within a time window (default: 5 within 15 minutes), you get a push notification with two buttons:

- **Block IP**: adds the IP to Home Assistant's own ban list (`ip_bans.yaml`) immediately, no restart needed. You get a confirmation notification.
- **Ignore**: dismisses the alert. You are not alerted about the same IP again within the time window.

Set the notify service (e.g. `notify.mobile_app_your_phone`), threshold and window under the integration's **Configure** options. Without a notify service, a persistent notification is created instead, without buttons.

Requirements and safety:

- Blocking requires `ip_ban_enabled: true` under `http:` in `configuration.yaml`. Without it, the notification still arrives but without the Block button.
- Loopback addresses and your `trusted_proxies` can never be blocked, so you can't lock yourself out through your reverse proxy.
- The Block button only works for IPs the integration actually alerted about.

The services `ha_security_audit.block_ip` and `ha_security_audit.unblock_ip` do the same from automations or Developer tools.

Events: `ha_security_audit_ip_threshold` (threshold reached) and `ha_security_audit_ip_blocked`.

## New findings

When an audit finds something that was not there at the last one, you get a notification with the finding and the change in the score; tapping it opens Repairs. A finding also counts as new when it gets more serious or names something new, such as one more user or app. This works across restarts. The first audit only records what is already there, and updates and failed logins are left out (Home Assistant and the alert above cover those). The event `ha_security_audit_new_findings` is fired with `old_score`, `score` and `findings`. Turn the notification off under **Configure → Settings**.

## Accepting a risk

Some findings are a deliberate choice. Open the finding under *Settings → Repairs* and pick **Accept the risk**, or use **Configure → Accept a risk**. You can add a note and a last day.

- An accepted risk costs no points and leaves Repairs. It stays listed in the score's `accepted` attribute and, with your note, in the `details` of its binary sensor.
- It covers what you saw, not the whole kind of finding: accept one webhook, and a second one is still reported. If the finding gets more serious, it also comes back.
- After the last day it counts again, and you are notified.
- Change your mind under **Configure → Take back an accepted risk**.

## New login alerts

Every minute the integration checks which devices each user logs in from. When a user logs in on a **new device** (a new login with username and password), you get a push notification, with a **Block IP** button for public IPs. The first run only records what's already there, so you're not flooded. The event `ha_security_audit_new_login` is fired as well.

Optionally (**Configure → Also notify about logins from new networks**) you can be notified when a known device is used from a new network. Addresses are grouped per /24 (IPv4) or /48 (IPv6). This is off by default because mobile data, iCloud Private Relay and AI assistants change IP constantly.

**Trusted networks** never trigger a notification. If you use Claude with Home Assistant, add Anthropic's outbound ranges `160.79.104.0/21, 153.61.208.0/20`.

## Online checks

Known vulnerabilities and maintenance status are looked up on GitHub (Home Assistant's own security advisories and each custom integration's repository). Responses are cached for 24 hours, also across restarts, to stay within GitHub's rate limit. If GitHub does not answer, an answer up to 7 days old is used. The external URL's TLS certificate is checked too. Turn this off under **Configure → Online checks** if you want the integration to be fully offline.

A check that could not be completed shows **Unknown**, never "OK". The `details` attribute says why, the score's `not_checked` attribute lists those checks, and GitHub is asked again after 30 minutes.

During startup only quick, local checks run. The full audit starts in the background once Home Assistant is up; until then the score and the remaining checks show **Unknown**.

Secret values are never read into sensors or Repairs: the YAML scan only reports file, line and key name.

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

[![Open your Home Assistant instance and open this repository in the Home Assistant Community Store.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=DanielMikkelsen99&repository=ha-security-audit&category=integration)

**HACS:** add this repository as a custom repository (type *Integration*), install **Security Audit**, restart, then add it under *Settings → Devices & services*.

**Manual:** copy `custom_components/ha_security_audit` into your `config/custom_components/` folder and restart.

## Options

Audit interval (hours), how many days before a token counts as unused, the failed-login threshold, and whether to create Repairs issues.

## Logo

The integration ships its own icon and logo in `brand/`, which Home Assistant 2026.3+ shows automatically.

## Notes

- Apart from the optional online checks (GitHub API, your own external URL), everything runs locally and nothing about your system is sent anywhere.
- IP ban detection uses an internal Home Assistant API. If that API changes, the check is skipped instead of failing.
- Failed logins are counted from the moment the integration starts, so the count resets after a restart.
