# Changelog

## Development

* Keep decisions visible on a single small display while request details scroll.
* Discover known AI rule locations and configure selected tools or explicit workspaces.
* Save Show Toast Notifications in the tray menu and display app, site and executable path values without redundant headers.

## 1.4.1 (2026-12-27)

- Fixed: a request with an attached file, and the installer's own check, failed when the asking tool was started from
  PowerShell 7. File hashes no longer depend on the PowerShell module path.

## 1.4.0 (2026-12-27)

First public version.

- The approval window: who asks, why, what changes, and the exact script, before the UAC prompt.
- Script and attached files fixed by SHA-256, run once from a folder only administrators can write.
- JSON answers with done, failed, declined, not now and waiting, so a tool can go on with other work.
- An installer that adds the rule to the AI tools on the PC, and `-Check`.
- The window opens on a side screen when there is one and does not take the keyboard.
- The monitor: one notification per prompt, app and website for passkey prompts, and a note when a UAC prompt came without
  an approval window.
