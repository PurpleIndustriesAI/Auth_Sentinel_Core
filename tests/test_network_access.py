"""Request-NetworkAccess.ps1 in Windows PowerShell 5.1. No test writes a firewall rule or opens a window."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "approval" / "Request-NetworkAccess.ps1"
pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


def ps(command):
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout.strip(), r.stderr


def test_check_says_whether_windows_would_ask():
    code, out, err = ps(f"& '{SCRIPT}' -Program 'C:\\no such folder\\made up.exe' -Check; exit $LASTEXITCODE")
    assert code == 6 and json.loads(out)["windows_may_ask"] is True, err


def test_a_missing_program_is_refused():
    code, out, _ = ps(f"& '{SCRIPT}' -Program 'C:\\no such folder\\made up.exe' -By T -Why W; exit $LASTEXITCODE")
    assert code == 5 and json.loads(out)["state"] == "bad_request"


def test_rules_are_read_like_windows_reads_them():
    rules = "'v2|Action=Allow|Active=TRUE|Dir=In|Profile=Private|App=C:\\t\\a.exe|','v2|Action=Block|Active=TRUE|Dir=In|App=C:\\T\\A.exe|','v2|Action=Allow|Active=TRUE|Dir=Out|App=C:\\t\\b.exe|'"
    code, out, err = ps(f". '{SCRIPT}' -Program x -Library; $c=Get-Covered 'C:\\t\\a.exe' @({rules}); $c.Private+$c.Public; (Get-Covered 'C:\\t\\b.exe' @({rules})).Count")
    assert out.split() == ["BlockBlock", "0"], err


@pytest.mark.parametrize("block,private", [("$true", "Block"), ("$false", "Allow")])
def test_job_is_valid_quotes_the_path_and_never_opens_public_networks(block, private):
    path = "C:\\it's here\\$(calc)\\a.exe"
    code, out, err = ps(f". '{SCRIPT}' -Program x -Library; $j=New-Job '{path.replace(chr(39), chr(39) * 2)}' {block}; $e=$null; "
                        "$t=[Management.Automation.Language.Parser]::ParseInput($j,[ref]$null,[ref]$e); $e.Count; $t.EndBlock.Statements[0].Right.Expression.Value; $j")
    lines = out.splitlines()
    assert lines[0] == "0" and lines[1] == path and '"' not in lines[2], err
    assert f"-Profile Private,Domain -Action {private}" in lines[2] and "-Profile Public -Action Block" in lines[2]
