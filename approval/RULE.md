# Standing rule: ask for administrator rights through the approval window

Set by the owner of this PC. It applies to every AI tool, script and app here. A bare Windows approval (UAC) does not say
who asks or why, so the owner is told to refuse it.

1. **Never open a UAC prompt directly.** Not with `Start-Process -Verb RunAs`, `sudo`, `gsudo`, an elevated scheduled task or
   an installer that elevates itself. First ask whether the job needs administrator rights at all.
2. **Use the standard window** (Windows PowerShell 5.1, no other needs). It shows who, why, what changes and the exact script:

       powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\AuthSentinel\Approval\Request-Approval.ps1" -By "TOOL NAME" -Title "Short action" -Why "Reason in plain words" -Does "First change|Second change" -Effect "What the owner will notice" -Script "C:\path\job.ps1" -Attach "C:\path\file1|C:\path\file2"

   `-Command "..."` takes a short script instead of `-Script`; it must not contain double quotes, which get lost on the way. Attached files are placed beside the script: use `$PSScriptRoot`.
   Run installers inside it with their silent option. Let the script `throw` or `exit 1` when something fails.
3. **Ask once.** Put all administrator steps of a job in one request. Describe everything the script does, truthfully.
4. **Do not wait idle.** It prints JSON: `done`, `failed`, `declined`, `not_now` or `waiting`. With `-NoWait` it returns at once;
   check with `-Status AS-XXXXXXXX`. Go on with all work that needs no administrator rights.
5. **Accept a no.** After `declined` do not ask again. After `not_now` ask again only when the owner is ready (`-Resume AS-XXXXXXXX`).
6. **Never click it yourself,** neither this window nor the Windows one, and put no passwords or keys in a request.
7. **Network access counts too.** Windows Firewall asks by itself, without a reason, when a program without a rule starts to
   accept connections (adb, a dev server, a test program). Before you start such a program for the first time, run
   `Request-NetworkAccess.ps1 -Program "C:\path\tool.exe" -Check` beside the script above: exit 0 means Windows will not ask.
   Otherwise let it listen on `127.0.0.1` only, or run the same script with `-By` and `-Why` instead of `-Check` (`-Block` when only
   this PC needs it) and start the program after the owner's yes.
8. If the window is not installed, tell the owner. It is `approval/` in github.com/PurpleIndustriesAI/Auth_Sentinel_Core;
   its `Install.ps1` is for the owner to run.
