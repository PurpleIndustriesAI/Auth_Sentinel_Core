# Contributing

Thank you for helping. Small, focused changes are the easiest to review.

## Report a problem

Open an issue with your Windows version, what you ran, the JSON answer and what you expected. Remove user names, paths,
website names and anything private from logs and screenshots first. Weaknesses go through [SECURITY.md](SECURITY.md).

## Change something

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pytest -q
```

- The approval window must keep working in Windows PowerShell 5.1 with nothing else installed.
- UAC stays the decision. Changes that skip it, weaken it or click it are not accepted.
- What the window shows must come from what will run. Add a test for every rule you touch.
- Say plainly what was not tested. Tests never open a real UAC prompt, so describe how you checked that part by hand.
- Tests and docs use made-up names, sites and folders, such as `example.com`.
