# The monitor

A tray app that notices authorization prompts, says what Windows reveals about them, and keeps a local log. The approval
window works without it. Together they can tell you when a UAC prompt came with no explanation.

## Install

Python 3.10 or newer, from the repository folder:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\pythonw AuthSentinel.pyw                    # window and tray icon
.venv\Scripts\pythonw -m auth_sentinel --tray             # tray only
powershell -File tools\New-Shortcut.ps1                   # optional Start Menu entry
```

## What it notices

| Prompt | Where it comes from | What it can name |
|---|---|---|
| UAC | `consent.exe` starting | The program chain of the elevated process, when Windows shows it |
| Windows Firewall | The firewall log, where Windows writes a blocking rule while it asks | Program, signature, what started it, networks, and the answer |
| Passkey, Windows Hello | The `Microsoft-Windows-WebAuthN/Operational` log | App and website |
| Windows Security | `CredentialUIBroker.exe` | App and purpose from the fixed text of the prompt |
| One-time code page | The title and address bar of the browser in front | Website, without query strings |

When something cannot be identified it says "unknown" and does not guess.

## Commands

```powershell
.venv\Scripts\python -m auth_sentinel crew status
.venv\Scripts\python -m auth_sentinel crew recent -n 20
.venv\Scripts\python -m auth_sentinel crew watch --seconds 30
.venv\Scripts\python -m auth_sentinel crew set notify on
.venv\Scripts\python -m auth_sentinel crew autostart on
.venv\Scripts\python -m auth_sentinel crew health            # is something watching right now?
.venv\Scripts\python -m auth_sentinel crew network C:\tools\server.exe   # will Windows Firewall ask?
```

For agents there is an MCP server on standard input and output: `python -m auth_sentinel.mcp_server`, with `auth_status`,
`auth_health`, `auth_network_check`, `auth_recent_prompts`, `auth_configure`, `auth_audit_log` and `auth_request_report`. No
tool can approve a prompt. Command Core and Hermes: [hosting.md](hosting.md).

## Privacy

- The log is `%USERPROFILE%\.authsentinel\monitor\audit.jsonl`. It holds metadata: time, type, app, publisher, website.
- PINs, passwords, codes, passkey answers and the contents of input fields are never read. No telemetry, no network requests.
- The log shows which sites you signed in to. Look through it before you attach it to a bug report.

## Limits

- It cannot see the secure desktop. For UAC it works from what it can observe before and after the prompt.
- App and publisher come from Windows event data and signatures of files. That is evidence, not proof of who asked.
- The firewall question is on the screen before the monitor can name it, about a second later.
- A logged request that ended does not prove a successful sign in.
- Windows can hide notifications. Always read the real prompt.
- Detection on Linux and macOS looks at process names only and was not tested on real machines.
- Apps can describe themselves in a [local declaration](app_registration.md). It is shown as an unverified self report.
