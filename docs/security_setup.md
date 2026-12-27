# Auth Sentinel Core setup and security

**Windows security tooling by Purple Industries.** Review who requested administrator rights and what will run before deciding in Windows.

## Install

Download or clone the repository and open PowerShell in the checkout. Review the approval directory. Run the inventory first to see the known profiles and rule locations.

```powershell
.\approval\Install.ps1 -Inventory
.\approval\Install.ps1
.\approval\Install.ps1 -Check
```

The installer requests consent through the native approval window before writing the helper to Program Files. Read the request and choose Continue when ready for Windows consent. After setup, reopen agent sessions as needed to load their instructions.

## Assign the rule

| Option or result | Meaning |
| --- | --- |
| Inventory | Report known rule locations and CLI matches as JSON without writing settings. |
| RulesOnly | Install rules while keeping the current native helper. |
| Only | Limit changes to specific tool IDs. |
| Workspace | Configure AGENTS.md at an explicit existing workspace for agents that load it. |
| manual_review | Existing content needs review. The installer leaves it intact. |
| host_integration_needed | The client needs an authorized local tool and a live check. |

```powershell
.\approval\Install.ps1 -RulesOnly -Only Codex,Kimi,CommandCore
.\approval\Install.ps1 -RulesOnly -Only Workspace -Workspace .\MyProject
.\approval\Install.ps1 -Check -RulesOnly -Only Codex
```

Known rule locations cover Claude Code, Codex, Antigravity and Gemini CLI, Kimi Code, Grok terminal, Hermes, Copilot CLI, Kiro, VS Code Copilot Chat, Cursor, Command Core, and shared agent rules. Discovery uses known profile paths and available CLI commands. For Core Bot, Grok Bot desktop, Claude Desktop, ChatGPT and other clients, configure the [canonical rule](../approval/RULE.md) through the approved local tool and verify that the session loads it. A rule file alone does not enforce every elevation path.

## Review a request

Check the requester, reason, expected changes and effect. Expand the script to review what will run. The window prefers a secondary display when available. On a short screen, the details scroll while the decision buttons stay visible.

Choose Decline to reject a request or Not now to pause it. Choose Continue when ready to decide in Windows. Match the request identifier under Show more details. Decline a bare Windows approval prompt you did not expect.

## Choose optional notifications

From the tray menu, toggle Show Toast Notifications. The choice is saved for the current user. The toast shows app, site and executable path values without headings. The native approval window and Windows consent still appear for an approval request. A legacy helper that requires a dispatched toast stops when toast notifications are off. Use the approval window for new requests.

## Validate and roll back

Run an inventory and a rules only installation in a disposable profile. Check the resulting rules and confirm one harmless request per agent using Not now in the native window. Confirm the buttons fit on a single small display with the script expanded. Toggle notifications and reopen the tray app to verify persistence.

To remove managed rules and keep the native helper, select RulesOnly with Remove. Use Only or Workspace to scope removal. Handle manual review results before attempting further changes.

```powershell
.\approval\Install.ps1 -Remove -RulesOnly -Only Codex
```

The [approval protocol](approval_window.md) describes results and troubleshooting. See [SECURITY.md](../SECURITY.md) to report a vulnerability and [Purple Industries](https://purpleindustries.us/) for the publisher.
