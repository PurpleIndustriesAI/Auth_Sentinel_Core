# Changelog

## Unreleased

Model: Claude Opus 5.6 (claude-opus-5-6), 2026-12-28

- Fixed: when the monitor did not end in time on a busy computer, the host stopped it without waiting until it was gone.
- Docs: GitHub Actions are off under the repository rules. Tests are run on a Windows PC before each merge.

## 1.5.0 (2026-12-28)

Model: Claude Opus 5.6 (claude-opus-5-6)

- New: Windows Firewall questions. When a program such as `adb.exe` starts to accept connections, Windows asks by itself and
  explains nothing. The monitor now names the program, its signature and what started it, and logs the answer.
- New: `Request-NetworkAccess.ps1` asks in the approval window before such a program is started and writes the rules, so
  Windows has nothing left to ask. Public networks stay blocked. `-Check` and `auth_network_check` tell whether it will ask.
- New: a Command Core app with its own page. The gateway keeps the monitor running. See [docs/hosting.md](docs/hosting.md).
- Fixed: the Hermes installer said "registered" without registering anything. It now does, checks that the server answers,
  keeps the rest of the file and can take the entry out again.
- More reliable: one monitor watches and another host takes over when it ends. A source that fails no longer stops the
  others. `crew health` and `auth_health` tell from the last sign of life whether something is watching.
- Changed: settings and log are in `%USERPROFILE%\.authsentinel\monitor`. Tools started by a Store app see a private copy
  of AppData and read another log than the monitor wrote. The earlier files are copied once.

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
