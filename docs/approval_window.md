# The standard approval window

A bare Windows approval (UAC) says "Windows PowerShell wants to make changes" and nothing about who asks or why. This
window comes first and says it: who asks, which program started the request, why, what will happen, what you will notice,
and, one click away, the exact script. It is the one way every AI tool, script and app on a computer can ask for
administrator rights. The rule the tools follow is [approval/RULE.md](../approval/RULE.md).

## Install on a computer

In a normal PowerShell, from this repository:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File approval\Install.ps1
```

It needs Windows PowerShell 5.1 only: no Python, no AuthSentinel app. It asks once, through the window itself, and copies
five files to `C:\Program Files\AuthSentinel\Approval`. Then it adds the rule to the global rules of every AI tool it finds
(Claude, OpenCode, Codex, Gemini, Copilot, Hermes, Grok, Kiro, VS Code, Cursor). Run it again to update; `-Check` only
reports. The folder can be copied to another computer as it is.

## Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File approval\Install.ps1 -Remove
```

This takes the rule out of every AI tool, leaves your own text there, and asks through the window to delete the program
folder. Results of earlier requests stay in `C:\Program Files\AuthSentinel\Runs`, and requests in
`%USERPROFILE%\.authsentinel`, until you delete them.

## Where it opens

The window opens on a side screen when there is one, stays on top there, and never takes the keyboard. Click it to answer.

## What the buttons do

| Button | Result for the tool that asked | Exit code |
|---|---|---|
| Continue, then Yes in Windows | `done`, or `failed` with the output | 0 or 1 |
| Continue, then No in Windows | the window comes back; nothing changed | |
| Not now, or closing the window | `not_now`: the tool goes on with other work and can reopen it with `-Resume` | 3 |
| Decline | `declined`: the tool does not ask again | 2 |
| nothing yet | `waiting`: the window stays, the tool goes on and checks with `-Status` | 4 |

A wrong request prints `bad_request` and exits with 5. `-Pending` lists what is still open. The same question asked twice
uses the window that is already open.

## What is protected

- **The script cannot be swapped.** The window shows the text taken from the job itself. Its SHA-256 is part of the command
  Windows approves, and the job carries the SHA-256 of every file. A change after the request means nothing runs. The files
  are copied to a folder only administrators can write, checked there, and run from there.
- **A request runs once.** The output and result are in `C:\Program Files\AuthSentinel\Runs\<request>`, which only
  administrators can write and the asking user can read.
- **You can compare.** The request number is in the window and under "Show more details" in the Windows prompt.
- Hidden and direction-changing characters are removed from the text and written out in the script view.

## Network access

Windows Firewall asks by itself when a program without a rule starts to accept connections. No program can put a window in
front of that question, so the way out is to ask earlier:

```powershell
$ask='C:\Program Files\AuthSentinel\Approval\Request-NetworkAccess.ps1'
powershell -NoProfile -ExecutionPolicy Bypass -File $ask -Program C:\tools\server.exe -Check      # 0: will not ask, 6: may ask
powershell -NoProfile -ExecutionPolicy Bypass -File $ask -Program C:\tools\server.exe -By "Tool" -Why "Your phone connects to it."
```

After your yes it writes two inbound rules in the group AuthSentinel: allowed on private networks, blocked on public ones.
`-Block` blocks both, which is enough when only programs on this PC use it. Earlier inbound rules for the same program are
replaced. A program that listens on `127.0.0.1` only needs none of this.

## What it does not protect

- The window explains, Windows decides. A program that already runs as you can draw a window that looks like this one and
  describe itself falsely. The description comes from the program that asks. Read the script when something is unexpected.
- It cannot add an explanation to a prompt from a program that does not use it, for example an installer you start yourself.
  With the AuthSentinel app running, its log says whether an approval window announced the prompt. If none did and you did
  not start it, choose No.
- An approved script may start other programs from folders you can write. The hash covers the script and its attached files only.
- Requests and output are stored as plain text. Never put passwords or keys in them.
- The person who approves should be the person who asks: with a separate administrator account the output stays readable to
  the asking user, but this was not tested.

Requests are kept in `%USERPROFILE%\.authsentinel\approvals`. It is not in LocalAppData, because apps from the Microsoft
Store see a private copy of that folder and the approved script would not find the request.
