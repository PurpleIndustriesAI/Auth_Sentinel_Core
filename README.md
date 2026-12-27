<div align="center">

<img src="assets/auth-sentinel.png" width="96" alt="">

# Auth Sentinel Core

**Review what an AI agent wants to run before Windows asks for administrator rights.**

Windows security tooling by [Purple Industries](https://purpleindustries.us/).

[![Tests](https://github.com/PurpleIndustriesAI/Auth_Sentinel_Core/actions/workflows/test.yml/badge.svg)](https://github.com/PurpleIndustriesAI/Auth_Sentinel_Core/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4)
![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391fe)

[Quick start](#quick-start) · [Compared with plain UAC](#compared-with-plain-uac) · [For AI agents](#for-ai-agents) · [How it works](#how-it-works) · [Limits](#what-it-does-not-do) · [FAQ](#faq)

<img src="docs/images/approval-window.png" width="420" alt="Auth Sentinel's native review window with the requester, reason, changes, expected effect and three decision buttons.">

<sub>Actual Windows approval window. Request identifier omitted.</sub>

[Setup and security guide](docs/security_setup.md) · [Offline HTML guide](docs/security_setup.html) · [Report a vulnerability](SECURITY.md)

</div>

## The problem

An AI coding agent, a script or an updater needs administrator rights. Windows dims the screen and says:

> Do you want to allow this app to make changes to your device? **Windows PowerShell**

Which agent? Which task? What changes? You can approve something you do not understand, or click No and stall the job.

Auth Sentinel Core puts one window in front of that prompt. It says who asks, why, what will change and what you will
notice, and shows the exact script one click away. Then Windows asks as usual. **UAC stays on and still makes the decision.**

## Quick start

You need Windows 10 or 11. The approval window needs nothing else: no Python, no service, no account, no network.

**1. Get it and install it** in a normal PowerShell, not as administrator:

```powershell
git clone https://github.com/PurpleIndustriesAI/Auth_Sentinel_Core.git
cd Auth_Sentinel_Core
powershell -NoProfile -ExecutionPolicy Bypass -File approval\Install.ps1
```

The installer asks through the window itself, so the first thing you see is the product. It does two things:

- copies four files to `C:\Program Files\AuthSentinel\Approval`, where other programs cannot change them
- adds [a short rule](approval/RULE.md) to the global instructions of the AI tools it finds on your PC, inside a marked
  block, so they use the window. Your own text there stays as it is.

**2. Try it** with a harmless request:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\AuthSentinel\Approval\Request-Approval.ps1" `
  -By "Me" -Title "Show the administrator check" -Why "I want to see how the window works." `
  -Does "Print whether this script has administrator rights" -Effect "Nothing changes." `
  -Command "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)"
```

**3. Check or update later:** `approval\Install.ps1 -Check` changes nothing and reports. Run it without `-Check` to update.
To remove it, see [Uninstall](docs/approval_window.md#uninstall).

## Compared with plain UAC

| | Plain UAC prompt | With Auth Sentinel Core |
|---|---|---|
| Who asks | The program being started, often just "Windows PowerShell" | The tool by name, plus the program Windows says started it |
| Why | Not shown | One plain sentence, required |
| What will change | Not shown | A list of the changes, required |
| What you will notice | Not shown | Restarts, flicker, downtime, or "Nothing restarts" |
| The code | A command line at most, under "Show more details" | The whole script, one click away |
| Script changed after you read it | Not checked | Stopped: script and files are fixed by SHA-256 |
| "Not now" | Only Yes or No | Yes, no, or later without failing the job |
| Answer for the tool | An error it has to guess about | JSON and an exit code: done, failed, declined, not now, waiting |
| Record | Not kept in one place | Output and result of each run in a folder only administrators can write |
| Where the decision is made | Windows, on the secure desktop | **The same. This does not replace it** |

UAC's own strengths stay: the secure desktop, the publisher check and the real decision. How it compares with `sudo`
for Windows and `gsudo`, and when you do not need this, is in [docs/comparison.md](docs/comparison.md).

## For AI agents

Start with an inventory, then assign the rule where you want it. Setup reports known profiles and supported adapters.

```powershell
.\approval\Install.ps1 -Inventory
.\approval\Install.ps1 -RulesOnly -Only Codex,Kimi,CommandCore
.\approval\Install.ps1 -RulesOnly -Only Workspace -Workspace .\MyProject
```

Core Bot, Grok Bot desktop and ChatGPT require a local tool that loads the [approval rule](approval/RULE.md). Verify their behavior in an authorized session. See the [agent setup guide](docs/security_setup.md#assign-the-rule) for coverage and rollback.

```powershell
$ask = "C:\Program Files\AuthSentinel\Approval\Request-Approval.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File $ask -By "Codex" -Title "Install the build tools" `
  -Why "The project does not compile without them." -Does "Run the installer silently|Write a log" `
  -Effect "About two minutes. Nothing restarts." -Script .\install-tools.ps1 -Attach ".\setup.exe" -NoWait
```

```json
{ "id": "AS-76DA836A", "state": "waiting", "title": "Install the build tools",
  "next": "The window is open. Go on with other work and check later with -Status AS-76DA836A." }
```

| State | Exit code | What the agent should do |
|---|---|---|
| `done` | 0 | Go on. The output is in the answer |
| `failed` | 1 | Read the output, fix the cause, make a new request |
| `declined` | 2 | Accept it. Do not ask again |
| `not_now` | 3 | Do other work. Reopen with `-Resume` when the person is ready |
| `waiting` | 4 | Do other work. Look again with `-Status` |
| `bad_request` | 5 | Fix the request |

Asking twice does not open two windows, and an unanswered request never blocks the agent.

## How it works

```mermaid
sequenceDiagram
    participant T as Agent or script
    participant W as Approval window
    participant U as Windows (UAC)
    participant J as Elevated job
    T->>W: who, why, what changes, script, files
    W->>W: fix the script and every file by SHA-256
    W-->>T: waiting (go on with other work)
    Note over W: You read it
    W->>U: Continue: asks Windows, with the request number
    U->>J: Yes
    J->>J: check every hash, copy to an admin-only folder
    J-->>T: done or failed, with the output
```

- **What you read is what runs.** The text in the window comes from the job itself. The job's hash is part of the command
  that Windows approves, and the job holds the hash of each attached file. If anything changed, nothing runs.
- **It runs once,** from `C:\Program Files\AuthSentinel\Runs\<request>`, which normal programs cannot write.
- **You can match the two prompts.** The request number is in the window and under "Show more details" in the UAC prompt.
- **Nothing is disguised.** Hidden and direction-changing characters are written out in the script view.

<details>
<summary><b>See the script view</b></summary>
<br>
<img src="docs/images/approval-window-script.png" width="560" alt="The same window with the exact script and its SHA-256 shown.">
</details>

More in [docs/approval_window.md](docs/approval_window.md).

## The monitor (optional)

The repository also has a small tray app. It notices UAC, Windows Hello, passkey and credential prompts, tells you which
app and website Windows names for them, and says when a UAC prompt came **without** an approval window. It keeps a local log
and never approves, blocks or clicks anything. It needs Python 3.10 or newer:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\pythonw AuthSentinel.pyw
```

Use **Show Toast Notifications** in the tray menu to hide or restore optional toasts. The approval window still appears. The choice is saved per user, and the toast displays the app name, site and executable path without extra headers.

Commands, the MCP server and its limits: [docs/monitor.md](docs/monitor.md).

## What it does not do

Read this before you rely on it.

- **It explains, Windows decides.** The words come from the program that asks, and a program can lie. A malicious program
  that already runs as you can also draw a window that looks like this one. Read the script when something is unexpected.
- **It does not intercept other prompts.** An installer you start yourself still shows a bare UAC prompt.
- **Agents follow the rule because they are told to.** It is an instruction, not a block.
- **The hash covers the script and its attached files,** not other programs the script starts.
- **Requests and output are plain text on your disk.** Never put passwords or keys in them.

The full list is in [docs/approval_window.md](docs/approval_window.md#what-it-does-not-protect). To report a weakness, see
[SECURITY.md](SECURITY.md).

## FAQ

**Does it work with a single screen?** Yes. The window uses the available desktop area. Long details and the expanded script scroll while the decision buttons stay visible. A secondary display is preferred when one is available.

**Does it turn UAC off or skip it?** No. You still get the Windows prompt every time. Leave UAC on.

**Why two clicks instead of one?** The first tells you what the second one is for. Only Windows can grant the rights, and
nothing here tries to get around that.

**Does it send anything anywhere?** The approval window and the monitor have no telemetry and make no network requests.

**Can an agent click Continue for me?** The rule forbids it, but a program running as you can operate normal windows. It
cannot click Yes on the secure desktop. That is why UAC stays the decision.

**Can I use it in my own installer or script?** Yes. It is one PowerShell file and prints JSON.

**macOS or Linux?** The approval window is for Windows. The monitor has basic detection for both, not tested on real machines.

## Status

Version 1.4.1 is the released baseline. This development branch adds single display layout, agent inventory and the toast preference. The automated tests run on Windows for every change and cover the request, the hashes, tampering, single use
and the answers. They cannot press Yes on the secure desktop, so the last step through a real UAC prompt is checked by hand.
See [CHANGELOG.md](CHANGELOG.md).

## Contributing

Bug reports with your Windows version and the JSON answer help most. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
