"""The approval window without Windows' own prompt: what is shown, what is fixed, and what runs."""
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from auth_sentinel import approvals, monitor

FOLDER = Path(__file__).resolve().parent.parent / "approval"
TOOL = FOLDER / "Request-Approval.ps1"
windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")


def ps(code, home, *args):
    # A PowerShell 7 module path, as a tool started from PowerShell 7 passes it on. The window must work with it.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env.update(USERPROFILE=str(home), PSModulePath=r"C:\Program Files\PowerShell\7\Modules")
    start = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass"]
    cmd = start + (["-Command", f". '{TOOL}' -Library; {code}"] if code else ["-File", str(TOOL), *args])
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=90)


def job(home, script, files=(), title="A title", before=""):
    """Make a job as a request would and run it through the real start command, in a test folder and without elevation."""
    (home / "job").mkdir(exist_ok=True)
    (home / "script.txt").write_text(script, "utf-8")
    q = lambda v: "'" + str(v).replace("'", "''") + "'"
    listed = ",".join(f"[pscustomobject]@{{name={q(f.name)};path={q(f)};sha256=(Get-FileSha {q(f)})}}" for f in files)
    made = ps(f"""
$j=[byte[]]$Utf8.GetBytes((New-Job 'AS-0000000A' ([IO.File]::ReadAllText('{home}\\script.txt')) @({listed}) '{home}\\runs' ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)))
[IO.File]::WriteAllBytes('{home}\\job\\job.ps1',$j)
Get-Bootstrap 'AS-0000000A' '{title}' '{home}\\job\\job.ps1' (Get-Sha $j)""", home)
    assert made.returncode == 0, made.stderr
    line = made.stdout.strip()

    def run():
        return subprocess.run(f"powershell.exe {line}", capture_output=True, text=True, timeout=90).returncode
    return line, run, home / "runs" / "AS-0000000A"


@windows
def test_runs_script_with_its_files_and_keeps_output(tmp_path):
    extra = tmp_path / "it's data.txt"
    extra.write_text("payload")
    line, run, out = job(tmp_path, "Get-Content (Join-Path $PSScriptRoot 'it''s data.txt'); 'line two'", [extra], title='Bad #> ""; calc $x')
    assert "#> calc" not in line and line.count("#>") == 1 and "$x" not in line
    assert run() == 0
    assert (out / "output.log").read_text("utf-8-sig").split() == ["payload", "line", "two"]
    assert json.loads((out / "result.json").read_text())["exit_code"] == 0
    assert run() == 88  # a request runs once


@windows
@pytest.mark.parametrize("script,code", [("exit 7", 7), ("throw 'no'", 1)])
def test_failure_is_reported(tmp_path, script, code):
    _, run, out = job(tmp_path, script)
    assert run() == code
    assert json.loads((out / "result.json").read_text())["exit_code"] == code


@windows
def test_changed_file_runs_nothing(tmp_path):
    f = tmp_path / "data.txt"
    f.write_text("good")
    mark = tmp_path / "ran.txt"
    _, run, out = job(tmp_path, f"'x' > '{mark}'", [f])
    f.write_text("evil")
    assert run() == 87 and not mark.exists()
    assert "changed after" in json.loads((out / "result.json").read_text())["error"]


@windows
def test_changed_job_runs_nothing(tmp_path):
    mark = tmp_path / "ran.txt"
    _, run, out = job(tmp_path, "'fine'")
    p = tmp_path / "job" / "job.ps1"
    p.write_text(f"'x' > '{mark}'; " + p.read_text("utf-8"), "utf-8")
    assert run() == 87 and not mark.exists() and not out.exists()


@windows
def test_text_is_made_safe(tmp_path):
    r = ps("""
$q=[string][char]0x202E; $l=Get-Line "Install$q`nnow" 90 'x'; if ($l -cne 'Install now') { throw "line: $l" }
$v=Get-Visible "a$q`tb`r`nc"; if ($v -cne "a[U+202E]`tb`r`nc") { throw "visible: $v" }
$s="it's "+[char]0x2019; if ((Invoke-Expression (Get-Quoted $s)) -cne $s) { throw 'quote' }
foreach ($t in '',('x'*91)) { $ok=$false; try { [void](Get-Line $t 90 'x') } catch { $ok=$true }; if (!$ok) { throw 'accepted' } }
'fine'""", tmp_path)
    assert r.stdout.strip() == "fine", r.stderr


@windows
@pytest.mark.parametrize("change", [{"-Why": None}, {"-Does": None}, {"-Effect": None}, {"-By": None}, {"-Command": None}, {"-Attach": "C:\\missing.exe"}])
def test_incomplete_request_opens_nothing(tmp_path, change):
    args = {"-By": "Test", "-Title": "T", "-Why": "W", "-Does": "D", "-Effect": "E", "-Command": "exit 0", **change}
    r = ps(None, tmp_path, *[x for k, v in args.items() if v for x in (k, v)])
    assert r.returncode == 5 and json.loads(r.stdout)["state"] == "bad_request"
    assert not (tmp_path / ".authsentinel").exists()


@windows
def test_rule_is_added_once_and_keeps_other_text(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".codex").mkdir()
    own = tmp_path / ".claude" / "CLAUDE.md"
    own.write_bytes("My r\u00fcle\r\n".encode())

    def install(*more):
        return subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(FOLDER / "Install.ps1"),
                               "-RulesOnly", "-HomeDir", str(tmp_path), *more], capture_output=True, text=True, timeout=90)
    assert install("-Check").returncode == 1
    assert install().returncode == 0
    first = own.read_bytes()
    assert first.startswith("My r\u00fcle\r\n".encode()) and first.count(b"APPROVAL-WINDOW-RULE start") == 1
    assert (tmp_path / ".codex" / "AGENTS.md").exists() and not (tmp_path / ".gemini").exists()
    assert install().returncode == 0 and own.read_bytes() == first
    assert install("-Check").returncode == 0


@windows
def test_lost_quotes_are_refused_not_run(tmp_path):
    r = ps(None, tmp_path, "-By", "Test", "-Title", "T", "-Why", "W", "-Does", "D", "-Effect", "E", "-Command", "exit", "0")
    assert r.returncode != 0 and not (tmp_path / ".authsentinel").exists()


def test_installer_command_has_no_double_quotes():
    line = next(x for x in (FOLDER / "Install.ps1").read_text("utf-8").splitlines() if x.strip().startswith("$job="))
    assert '"' not in line


def record(root, name, state, at):
    d = root / name
    d.mkdir(parents=True)
    (d / "state.json").write_text(json.dumps({"state": state, "at": at.strftime("%Y-%m-%dT%H:%M:%S.%f") + "7Z"}))
    (d / "request.json").write_text(json.dumps({"by": "Claude Code", "title": "Install it", "why": "Because"}))


def test_monitor_names_an_announced_prompt_only(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    root = tmp_path / "approvals"
    monkeypatch.setattr(approvals, "store", lambda: root)
    watcher = monitor.ProcessPromptWatcher()
    assert "No approval window announced" in watcher._prompt_alert(None, "uac", "UAC")["detail"]
    record(root, "AS-00000001", "waiting", now)
    record(root, "AS-00000002", "asking_windows", now - timedelta(seconds=600))
    assert approvals.announced() is None
    record(root, "AS-00000003", "asking_windows", now - timedelta(seconds=5))
    alert = watcher._prompt_alert(None, "uac", "UAC")
    assert alert["request"] == "AS-00000003" and "Claude Code asks: Install it" in alert["detail"]
    assert "request" not in watcher._prompt_alert(None, "credui", "Credential")


def test_approved_request_keeps_its_label_only_with_its_own_number():
    told = {"id": "AS-0000000A", "by": "Claude Code", "title": "Install it", "why": "x"}
    label = monitor._announced_label(told, ["powershell.exe", "-Command", "<# AuthSentinel AS-0000000A: Install it #> x"])
    assert label == {"app": "Claude Code", "session": "AS-0000000A", "reason": "Install it"}
    assert monitor._announced_label(told, ["powershell.exe", "<# AuthSentinel AS-0000000B: other #>"]) is None
    assert monitor._announced_label(told, []) is None
    assert monitor._announced_label(None, ["AuthSentinel AS-0000000A:"]) is None


@windows
def test_window_prefers_a_side_screen_and_falls_back_to_the_only_one(tmp_path):
    code = ("$m=[pscustomobject]@{Primary=$true;N='main'}; $l=[pscustomobject]@{Primary=$false;N='side'}; "
            "(Get-Place @($m,$l)).N; (Get-Place @($m)).N")
    assert ps(code, tmp_path).stdout.split() == ["side", "main"]


@windows
def test_window_does_not_take_the_keyboard():
    text = TOOL.read_text("utf-8")
    assert "$f.Activate()" not in text and "TopMost=$true" not in text and "ShowWithoutActivation" in text


@windows
def test_a_request_with_a_file_works_under_a_powershell_7_module_path(tmp_path):
    (tmp_path / "data.txt").write_text("x", "utf-8")
    made = ps(f"$By='T'; $Title='T'; $Why='W'; $Does='D'; $Effect='E'; $Command='1'; $Attach='{tmp_path / 'data.txt'}'; New-Request", tmp_path)
    assert made.returncode == 0, made.stderr
    assert made.stdout.strip().startswith("AS-")


@windows
def test_remove_takes_out_the_rule_and_keeps_the_persons_own_text(tmp_path):
    own = b"# My rules\n\nBe kind.\n"
    for name in (".claude", ".codex", ".kiro", ".cursor"):
        (tmp_path / name).mkdir()
    note = tmp_path / ".claude" / "CLAUDE.md"
    note.write_bytes(own)

    def install(*args):
        env = {**{k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}, "PSModulePath": r"C:\Program Files\PowerShell\7\Modules"}
        return subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(FOLDER / "Install.ps1"),
                               "-HomeDir", str(tmp_path), "-RulesOnly", *args], env=env, capture_output=True, text=True, timeout=90)
    assert install().returncode == 0
    assert "Request-Approval.ps1" in note.read_text("utf-8") and "Be kind." in note.read_text("utf-8")
    assert (tmp_path / ".cursor/plugins/local/approval-window/.cursor-plugin/plugin.json").is_file()
    done = install("-Remove")
    assert done.returncode == 0, done.stderr
    assert note.read_bytes() == own
    assert (tmp_path / ".codex" / "AGENTS.md").read_bytes() == b""
    assert not (tmp_path / ".kiro/steering/approval-window.md").exists()
    assert not (tmp_path / ".cursor/plugins/local/approval-window").exists()
    assert (tmp_path / ".cursor/plugins/local").is_dir()


@windows
def test_single_small_work_area_contains_scroll_and_fixed_buttons(tmp_path):
    code = """
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$f=New-Object Windows.Forms.Form
$s=New-Object Windows.Forms.Panel
$s.AutoScrollMinSize=[Drawing.Size]::new(300,1000)
$r=New-Object Windows.Forms.FlowLayoutPanel
$r.Height=64
Set-ApprovalPanels $f $s $r
$a=[Drawing.Rectangle]::new(-640,24,640,432)
$b=Get-ApprovalBounds $a 940 1240
$f.SetBounds($b.X,$b.Y,$b.Width,$b.Height)
$f.PerformLayout()
if (!$a.Contains($f.Bounds) -or !$s.AutoScroll -or $s.Bottom -gt $r.Top) { throw 'Controls are clipped' }
if ($r.Bottom -ne $f.ClientSize.Height -or $s.DisplayRectangle.Height -le $s.ClientSize.Height) { throw 'Scroll or footer is unavailable' }
$f.Dispose()
'layout verified'
"""
    result = ps(code, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "layout verified" in result.stdout


@windows
def test_rule_inventory_and_scoped_setup(tmp_path):
    for name in (".kimi-code", ".codex", ".codex-crew/skills"):
        (tmp_path / name).mkdir(parents=True)
    workspace = tmp_path / "A workspace"
    workspace.mkdir()
    own = workspace / "AGENTS.md"
    own.write_bytes(b"# Existing project rules\n")
    installer = FOLDER / "Install.ps1"
    base = ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(installer),
            "-HomeDir", str(tmp_path), "-CommandCore", str(tmp_path / ".codex-crew")]
    before = sorted(str(path) for path in tmp_path.rglob("*"))
    probe = subprocess.run(base + ["-Inventory", "-Workspace", str(workspace)], capture_output=True, text=True, timeout=25)
    assert probe.returncode == 0, probe.stderr
    rows = {row["id"]: row["state"] for row in json.loads(probe.stdout)}
    assert rows["Kimi"] == rows["CommandCore"] == rows["Workspace"] == "rule_needed"
    assert rows["ChatGPT"] == "host_integration_needed"
    assert before == sorted(str(path) for path in tmp_path.rglob("*"))
    only = subprocess.run(base + ["-RulesOnly", "-Only", "Kimi"], capture_output=True, text=True, timeout=25)
    assert only.returncode == 0, only.stderr
    assert (tmp_path / ".kimi-code/AGENTS.md").is_file()
    assert not (tmp_path / ".codex/AGENTS.md").exists()
    chooser = base + ["-RulesOnly", "-Workspace", str(workspace), "-Only", "Workspace"]
    first = subprocess.run(chooser, capture_output=True, text=True, timeout=25)
    assert first.returncode == 0, first.stderr
    installed = own.read_bytes()
    repeat = subprocess.run(chooser, capture_output=True, text=True, timeout=25)
    assert repeat.returncode == 0 and own.read_bytes() == installed
    clean = subprocess.run(chooser + ["-Remove"], capture_output=True, text=True, timeout=25)
    assert clean.returncode == 0 and own.read_bytes() == b"# Existing project rules\n"


@windows
def test_setup_leaves_existing_unmanaged_steering_alone(tmp_path):
    rule = tmp_path / ".kiro/steering/approval-window.md"
    rule.parent.mkdir(parents=True)
    rule.write_bytes(b"Custom local steering.")
    command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(FOLDER / "Install.ps1"),
               "-RulesOnly", "-HomeDir", str(tmp_path), "-Only", "Kiro"]
    for args in (command, command + ["-Remove"]):
        run = subprocess.run(args, capture_output=True, text=True, timeout=25)
        assert run.returncode == 1 and "manual review" in run.stdout
        assert rule.read_bytes() == b"Custom local steering."
