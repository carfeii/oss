https://github.com/ntop/ntopng

# Missing Authorization in REST API Allows Any Authenticated User to Delete and Acknowledge Security Alerts Across the Entire System (CWE-862)

**Affected versions: <= commit `9ccf15ef89d9d5d260adce5fbea285dbe8f10bbd`**

## Summary

Nine REST API endpoints that mutate the alert-tracking tables lack any authorization check, allowing any authenticated user, including the lowest-privilege "unprivileged" role, to delete or mass-acknowledge security alerts belonging to every other user and every monitored host, network, MAC, interface, and the system itself.

| Endpoint | Operation |
|---|---|
| `POST /lua/rest/v2/delete/am_host/alerts.lua` | Delete active-monitoring host alerts |
| `GET /lua/rest/v2/acknowledge/system/alerts.lua` | Acknowledge (silence) system alerts |
| `GET /lua/rest/v2/acknowledge/user/alerts.lua` | Acknowledge user alerts |
| `GET /lua/rest/v2/acknowledge/am_host/alerts.lua` | Acknowledge active-monitoring host alerts |
| `GET /lua/rest/v2/acknowledge/host/alerts.lua` | Acknowledge host alerts |
| `GET /lua/rest/v2/acknowledge/mac/alerts.lua` | Acknowledge MAC alerts |
| `GET /lua/rest/v2/acknowledge/interface/alerts.lua` | Acknowledge interface alerts |
| `GET /lua/rest/v2/acknowledge/network/alerts.lua` | Acknowledge network alerts |
| `GET /lua/rest/v2/acknowledge/flow/alerts.lua` | Acknowledge flow alerts |

Every one of these mutates the alerts table with no restriction to the acting user's own allowed networks, no capability requirement, and (for the eight `acknowledge` endpoints) no CSRF protection either, since they are plain `GET` requests.

## Details

The read-only counterpart `scripts/lua/rest/v2/get/am_host/alert/list.lua` enforces:

```lua
local auth = require "auth"
...
if not auth.has_capability(auth.capabilities.alerts) then
    rest_utils.answer(rest_utils.consts.err.not_granted)
    return
end
```

And eight of the ten `scripts/lua/rest/v2/delete/*/alerts.lua` files enforce:

```lua
if not isAdministrator() then
   rest_utils.answer(rest_utils.consts.err.not_granted)
   return
end
```

`delete/am_host/alerts.lua` has no such check at all:

```lua
local am_alert_store = require "am_alert_store".new()
interface.select(getSystemInterfaceId())
am_alert_store:add_request_filters(true)
am_alert_store:delete()
rest_utils.answer(rc)
```

And every file under `scripts/lua/rest/v2/acknowledge/` is built the same way, with no check before calling `acknowledge()`:

```lua
local system_alert_store = require "system_alert_store".new()
interface.select(getSystemInterfaceId())
system_alert_store:add_request_filters(true)
system_alert_store:acknowledge(_GET["label"])
rest_utils.answer(rc)
```

`alert_store:delete()` and `alert_store:acknowledge()` (`scripts/lua/modules/alert_store/alert_store.lua`) build and execute the real SQL mutation with no privilege check and no per-user scoping, and `add_request_filters()` never adds an `allowed_networks` or interface-ownership restriction, so any authenticated session can match and mutate rows belonging to any other user or any monitored entity.

## Steps To Reproduce

1. Admin creates a non-admin account `testuser` with `allow_alerts` disabled.
2. `testuser` logs in.
3. Controls: `testuser` is correctly blocked (`NOT_GRANTED`) on the capability-gated read sibling (`get/am_host/alert/list.lua`) and on a properly-gated delete sibling (`delete/host/alerts.lua`).
4. As the same `testuser`, every one of the 9 vulnerable endpoints returns success (`{"rc":0,"rc_str":"OK"}`), executing the real `DELETE`/`UPDATE` SQL statement against the live alerts tables.

All eight `acknowledge` endpoints are plain `GET` requests, and `delete/am_host/alerts.lua`'s `POST` succeeds with no CSRF token, so each is independently deliverable without the attacker needing valid credentials, by getting any logged-in user of any role to load a crafted URL.

## Impact

Any authenticated ntopng user, including the most restricted "unprivileged" role with `allow_alerts` disabled, can permanently delete active-monitoring host alert history and mass-acknowledge every alert category system-wide, with an attacker-chosen label, without the `alerts` capability or administrator rights, and unscoped by their own `allowed_networks`. In an environment using ntopng for security monitoring, this allows an insider threat, a compromised low-privilege account, or (via the GET-based CSRF vector) an unauthenticated web attacker tricking a logged-in victim, to blind the entire alerting subsystem immediately before or during an attack, with no record left for responders to review.

## Suggested fix

Add the following guard at the top of `delete/am_host/alerts.lua` and every file under `scripts/lua/rest/v2/acknowledge/`, matching the pattern already used by the capability-gated read endpoints:

```lua
local auth = require "auth"
if not auth.has_capability(auth.capabilities.alerts) then
    rest_utils.answer(rest_utils.consts.err.not_granted)
    return
end
```

Separately, consider adding an `allowed_networks`/interface ownership restriction inside `alert_store:add_request_filters()` so that even a correctly-capability-gated user cannot mutate alerts for hosts or networks outside their own visibility.

CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H (8.1, High)
CWE-862: Missing Authorization

## Disclosure
 - 4 Nov 2026 - opened https://github.com/ntop/ntopng/security/advisories/GHSA-cwvm-hjj8-hg78
 - fixed on dev and 7.0-stable: `acknowledge/{system,user,am_host,host,mac,interface,network,flow}/alerts.lua` gated on `auth.has_capability(auth.capabilities.alerts)` in [8855a1e455](https://github.com/ntop/ntopng/commit/8855a1e4557767aff63708888b7844229565fd36) (2026-11-17); `delete/am_host/alerts.lua` gated on `isAdministrator()` in [2ff378e9e6](https://github.com/ntop/ntopng/commit/2ff378e9e6ff9533727aa180a241a1319c4e32f6) (#11261, 2026-11-27); the GET-based CSRF vector fixed in [d240ffb22d](https://github.com/ntop/ntopng/commit/d240ffb22d5824e90829357192ea650c32c4a194) (2026-11-17)

<img width="1047" height="1132" alt="image" src="images/ntopng-fix-confirmation.png" />
