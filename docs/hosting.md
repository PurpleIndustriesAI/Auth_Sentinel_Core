# Hosting the monitor

The monitor can live in the tray, in Command Core or in a terminal. Hermes and other agents talk to it over MCP. Only one
monitor watches at a time. The others stand by and take over within seconds when it ends, also after a crash, so you get
neither a gap nor a double alert. `python -m auth_sentinel crew health` says who is watching.

No host can approve, answer or click a prompt.

## Command Core

The repository is a Command Core app: [app.json](../app.json), [backend/routes.py](../backend/routes.py) and
[ui/index.mjs](../ui/index.mjs).

1. In Command Core, trust the folder of this repository under the app name `auth-sentinel`.
2. Install the app from that folder and enable it. The page **Auth Sentinel** appears in the navigation.

It shows whether something is watching, the newest prompts and approval requests, switches for each kind of prompt, and a
check whether Windows Firewall will ask about a program. The monitor is a child process of the gateway: a fault in it cannot
stop the gateway, it is started again when it ends, and it ends with the gateway. Every route is for the owner only.

It uses the packages Command Core installs from `requirements.txt`. When those are missing it uses a Python environment in
`%USERPROFILE%\.authsentinel\venv`, if there is one.

## Hermes

```powershell
launchers\install-hermes.bat                        # makes .venv, then registers
python integrations\hermes\install.py --check       # is it registered, and does it answer?
python integrations\hermes\install.py --remove
hermes mcp test auth-sentinel                       # Hermes' own check
```

It adds a marked entry under `mcp_servers` in `~/.hermes/config.yaml` and leaves everything else as it is. The earlier file is
kept beside it. It registers nothing when the server does not answer.

The tools are listed in [hermes.json](../hermes.json). `auth_network_check` is the one to call before a program that accepts
connections is started.
