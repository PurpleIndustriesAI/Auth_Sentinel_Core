$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot '..\integrations\Invoke-LabeledElevation.ps1'
$global:AuthSentinelTestElevations = 0
$global:AuthSentinelTestRequest = $null
$elevation = {
    param($TargetScript, $RequestedBy, $ShouldWait)
    $global:AuthSentinelTestElevations += 1
    return 0
}

try {
    & $helper -App 'Kimi' -Session 'Test' -Reason 'Failure must stop' -Script $PSCommandPath `
        -Reporter { param($Request) return $false } -Elevation $elevation
    throw 'A failed report unexpectedly allowed the helper to continue'
} catch {
    if ($_.Exception.Message -eq 'A failed report unexpectedly allowed the helper to continue') { throw }
}
if ($global:AuthSentinelTestElevations -ne 0) { throw 'Elevation ran after a failed report' }

$null = & $helper -App 'Kimi' -Session 'Test' -Reason 'Success path' -Script $PSCommandPath `
    -Reporter { param($Request) $global:AuthSentinelTestRequest = $Request; return $true } -Elevation $elevation
if ($global:AuthSentinelTestElevations -ne 1) { throw 'The successful mock did not invoke elevation exactly once' }
if ($global:AuthSentinelTestRequest.app -ne 'Kimi') { throw 'Declared app attribution was not preserved' }
Remove-Variable AuthSentinelTestElevations,AuthSentinelTestRequest -Scope Global
Write-Output 'Labeled elevation tests passed without UAC'
