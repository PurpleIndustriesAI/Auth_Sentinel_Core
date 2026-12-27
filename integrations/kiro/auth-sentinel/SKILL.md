---
name: auth-sentinel
description: Inspect and control AuthSentinel, the local watcher that notifies the user about Windows Hello / passkey, UAC, and OS credential prompts (who is asking, for what site/app). Use when the user asks what they approved, wants prompt alerts toggled, or wants recent approval history.
---

# AuthSentinel

Headless JSON interface (never returns credentials, signatures or tokens):

- `python -m auth_sentinel crew status` — version, settings, autostart
- `python -m auth_sentinel crew recent -n 20` — recent approval prompts (site, requesting app, publisher)
- `python -m auth_sentinel crew set notify on|off` (also `watch_uac`, `watch_webauthn`)
- `python -m auth_sentinel crew autostart on|off|status`
- `python -m auth_sentinel crew watch --seconds 30` — JSON-lines stream of live alerts

Rules for agents: never approve, dismiss or automate Hello/UAC prompts; only report them. If a prompt names an unknown site or unsigned app, tell the user before they approve. If packaged, replace `python -m auth_sentinel` with the `AuthSentinel` executable.

Before using the reviewed labeled elevation helper, report the declared app, session, reason, and target script with `auth_request_report` through MCP. The helper also performs this step through CLI standard input and stops if reporting or toast command execution fails. Declared attribution is not independent verification. Never place secrets in request fields.

## Asking for administrator rights
Never open a UAC prompt directly. Use the standard approval window: `C:\Program Files\AuthSentinel\Approval\Request-Approval.ps1` (rule: `approval/RULE.md`, details: `docs/approval_window.md`).
