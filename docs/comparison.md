# Compared with UAC, sudo for Windows and gsudo

These tools solve different problems. UAC decides. `sudo` and `gsudo` make elevation convenient from a terminal. Auth
Sentinel Core makes a request understandable to a person who did not type it.

| | Plain UAC (`Start-Process -Verb RunAs`) | Sudo for Windows | gsudo | Auth Sentinel Core |
|---|---|---|---|---|
| Made for | Any program | A person at a terminal | A person at a terminal | A tool or agent asking a person |
| Comes with Windows | Yes | Windows 11 24H2 or newer, off by default | No | No |
| Uses the UAC prompt | It is the prompt | Yes | Yes | Yes |
| Says who asks and why | No | No | No | Yes |
| Shows the full script first | No | No | No | Yes |
| Fixes script and files by hash | No | No | No | Yes |
| "Not now" and later | No | No | No | Yes |
| Structured result | No | Exit code | Exit code | JSON and exit code |
| Output of the elevated command | In its own window | In the same terminal, depending on the mode | In the same terminal | In the answer and a protected log |
| Several commands after one approval | No | No | Yes, with its optional cache | No, one request runs once |

## What the UAC prompt shows

For a signed Windows program it shows the program name, "Verified publisher: Microsoft Windows" and, under "Show more
details", the program location or command line. That is correct, and it is of little use when the program is PowerShell:
every script on the PC looks the same.

## What stays the same

- The UAC setting, the secure desktop and the need for an administrator's Yes.
- The risk of saying yes to something harmful. More information helps you judge. It does not judge for you.
- Microsoft does not treat UAC in its default mode as a security boundary between programs of the same administrator. This
  tool does not change that.

## When you do not need it

- You typed the command yourself and know what it does. `sudo` or `gsudo` is quicker.
- The job needs no administrator rights. Ask that first; it is the best answer.
- You manage many PCs. Use your management tool instead of prompts.

## The cost

One more window and one more click for each request. Tools are asked to put all administrator steps of a job into one
request, so there should be fewer Windows prompts, not more.
