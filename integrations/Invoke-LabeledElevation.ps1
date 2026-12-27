<#
.SYNOPSIS
  Reports declared attribution to AuthSentinel, then requests elevation.

.DESCRIPTION
  The request travels over standard input instead of the command line. Elevation
  stops if validation, the audit write, or notification dispatch fails. The
  attribution is declared by the requesting app and is not independent proof.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $App,
    [Parameter(Mandatory)] [string] $Session,
    [Parameter(Mandatory)] [string] $Reason,
    [Parameter(Mandatory)] [string] $Script,
    [switch] $Wait,
    # Injection points support tests without opening UAC. Normal callers omit them.
    [scriptblock] $Reporter,
    [scriptblock] $Elevation
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Script -PathType Leaf)) { throw "Script not found" }
if (($env:PYTEST_CURRENT_TEST -or $env:AUTHSENTINEL_TEST_MODE) -and -not $PSBoundParameters.ContainsKey('Reporter') -and -not $PSBoundParameters.ContainsKey('Elevation')) {
    throw 'Live UAC elevation is blocked inside automated test runs.'
}

$request = @{
    app = $App
    session = $Session
    reason = $Reason
    script = (Resolve-Path -LiteralPath $Script).Path
}

$usingDefaultReporter = -not $Reporter
if (-not $Reporter) {
    $Reporter = {
        param($Request)
        $python = if ($env:AUTHSENTINEL_PYTHON) { $env:AUTHSENTINEL_PYTHON } else { 'python.exe' }
        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $python
        $start.Arguments = '-m auth_sentinel report --stdin'
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::Start($start)
        $process.StandardInput.Write(($Request | ConvertTo-Json -Compress))
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEnd()
        $stderr = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) {
            Write-Error "AuthSentinel rejected the request with exit code $($process.ExitCode): $stderr"
        }
        $result = $stdout | ConvertFrom-Json
        return [bool] ($result.recorded -and $result.notification_dispatched)
    }
}

if (-not $Elevation) {
    $Elevation = {
        param($TargetScript, $RequestedBy, $ShouldWait)
        $quoted = { param($Value) '"' + ($Value -replace '"', "'") + '"' }
        $arguments = "-NoProfile -ExecutionPolicy Bypass -File $(& $quoted $TargetScript) -RequestedBy $(& $quoted $RequestedBy)"
        $process = Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList $arguments -PassThru -Wait:$ShouldWait
        if ($ShouldWait) { return $process.ExitCode }
        return 0
    }
}

# This is the fail closed boundary. No elevation call occurs after a false result
# or a reporting exception.
$reported = & $Reporter $request
if (-not $reported) { throw 'AuthSentinel did not record and dispatch the request. Elevation was not started.' }

$requestedBy = "$App | $Session | $Reason"
try {
    & $Elevation $request.script $requestedBy $Wait.IsPresent
} catch {
    if ($usingDefaultReporter) {
        try {
            $python = if ($env:AUTHSENTINEL_PYTHON) { $env:AUTHSENTINEL_PYTHON } else { 'python.exe' }
            $cancel = [System.Diagnostics.ProcessStartInfo]::new()
            $cancel.FileName = $python
            $cancel.Arguments = '-m auth_sentinel report --cancel-stdin'
            $cancel.UseShellExecute = $false
            $cancel.CreateNoWindow = $true
            $cancel.RedirectStandardInput = $true
            $cancel.RedirectStandardOutput = $true
            $cancel.RedirectStandardError = $true
            $proc = [System.Diagnostics.Process]::Start($cancel)
            $proc.StandardInput.Write(($request | ConvertTo-Json -Compress))
            $proc.StandardInput.Close()
            $proc.WaitForExit(3000) | Out-Null
        } catch {}
    }
    throw
}
