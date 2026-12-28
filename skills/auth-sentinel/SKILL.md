---
name: auth-sentinel
description: Inspect and control AuthSentinel, the local watchdog that alerts the user about Windows Hello / passkey, UAC, and OS credential prompts (declaring program, publisher, domain, path, PID).
version: 1.5.0
---

# AuthSentinel Skill

AuthSentinel guards users from blind authorization by auditing Windows Hello / WebAuthn assertions, UAC elevations (`consent.exe`), and Credential Broker requests.

## Autonomous Agent Commands

```bash
# 1. Inspect Watchdog Status & Active Configuration
python -m auth_sentinel crew status

# 2. View Recent Prompt History with Forensic Caller Metadata
python -m auth_sentinel crew recent -n 20

# 3. Configure Alert Behaviors
python -m auth_sentinel crew set notify on
python -m auth_sentinel crew set watch_uac on
python -m auth_sentinel crew set watch_webauthn on

# 4. Check or Toggle Windows Autostart Registry Launch
python -m auth_sentinel crew autostart status
python -m auth_sentinel crew autostart on

# 5. Is it watching right now?
python -m auth_sentinel crew health

# 6. Will Windows Firewall ask about a program? Check before you start one that accepts connections
python -m auth_sentinel crew network "C:\path\tool.exe"

# 7. Live JSON-Lines Security Prompt Stream
python -m auth_sentinel crew watch --seconds 30
```

## Model Context Protocol (MCP) Interface

Connect via stdio MCP: `python -m auth_sentinel.mcp_server`
- `auth_status`: Status of watchdog, active settings, autostart, alert counts.
- `auth_recent_prompts`: Recent prompts (site, requesting app, publisher, PID).
- `auth_configure`: Toggle notification, sound, or autostart.
- `auth_audit_log`: Direct query of the Windows WebAuthn operational event log.

## Security Rules for Autonomous Agents
- **Zero Credential Exposure**: Never approve, dismiss, or automate Hello/UAC prompts.
- **Forensic Verification**: If a prompt names an unknown site or unsigned app, warn the user before approval.
- **Offline & Private**: Zero telemetry; no private keys, signatures, or passwords are ever captured or transmitted.

## Asking for administrator rights
Never open a UAC prompt directly. Use the standard approval window: `C:\Program Files\AuthSentinel\Approval\Request-Approval.ps1` (rule: `approval/RULE.md`, details: `docs/approval_window.md`).
