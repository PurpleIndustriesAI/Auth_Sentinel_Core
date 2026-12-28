<#
.SYNOPSIS
  Ask about network access in the approval window, before Windows Firewall asks with a question that explains nothing.
.DESCRIPTION
  A program that accepts connections and has no firewall rule makes Windows open its own question. No program can put a
  window in front of that one. This makes it unnecessary: it asks first, and then writes the rules, so Windows has
  nothing left to ask. Default: allowed on private networks, blocked on public ones. -Block blocks both, which is enough
  for a program that only needs connections from this computer.
  -Check changes nothing: exit 0 when Windows will not ask, 6 when it may ask.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File Request-NetworkAccess.ps1 -Program C:\tools\adb.exe -By "Claude Code" -Why "It finds your phone on the home network."
#>
[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Mandatory)][string]$Program, [string]$By, [string]$Why, [switch]$Block, [switch]$Check, [switch]$NoWait, [switch]$Library)
$ErrorActionPreference='Stop'
$RulesKey='HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
function Get-Covered([string]$Path, [string[]]$Rules) {
    $covered=@{}
    foreach ($text in $Rules) {
        $app=''; $dir=''; $active='TRUE'; $action=''; $nets=@()
        foreach ($part in $text.Split('|')) {
            $k,$v=$part.Split('=',2)
            switch ($k) { 'App' { $app=[Environment]::ExpandEnvironmentVariables($v) } 'Dir' { $dir=$v } 'Active' { $active=$v } 'Action' { $action=$v } 'Profile' { $nets+=$v } }
        }
        if ($app -ne $Path -or $dir -ne 'In' -or $active -ne 'TRUE') { continue }
        if (!$nets.Count) { $nets='Private','Public' }
        foreach ($n in $nets) { if ($covered[$n] -ne 'Block') { $covered[$n]=$action } }
    }
    $covered
}
function New-Job([string]$Path, [bool]$BlockAll) {
    $p=$Path.Replace("'","''"); $name='AuthSentinel: '+[IO.Path]::GetFileName($Path).Replace("'","''"); $private=if ($BlockAll) { 'Block' } else { 'Allow' }
    # Rules for this program that Windows or an earlier request wrote are replaced, or an old blocking rule would win.
    "`$p='$p'; Get-NetFirewallApplicationFilter -Program `$p -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object { `$_.Direction -eq 'Inbound' } | Remove-NetFirewallRule; [void](New-NetFirewallRule -DisplayName '$name (private networks)' -Group 'AuthSentinel' -Direction Inbound -Program `$p -Profile Private,Domain -Action $private -ErrorAction Stop); [void](New-NetFirewallRule -DisplayName '$name (public networks)' -Group 'AuthSentinel' -Direction Inbound -Program `$p -Profile Public -Action Block -ErrorAction Stop); 'Rules written for ' + `$p"
}
if ($Library) { return }
$full=[IO.Path]::GetFullPath($Program)
$item=Get-Item -LiteralPath $RulesKey
$covered=Get-Covered $full @($item.GetValueNames() | ForEach-Object { [string]$item.GetValue($_) })
$ask=!($covered.ContainsKey('Private') -and $covered.ContainsKey('Public'))
if ($Check) {
    [ordered]@{ program=$full; windows_may_ask=$ask; private="$($covered['Private'])"; public="$($covered['Public'])" } | ConvertTo-Json
    if ($ask) { exit 6 }; exit 0
}
if (!(Test-Path -LiteralPath $full -PathType Leaf)) { [ordered]@{ state='bad_request'; error='The program does not exist.' } | ConvertTo-Json; exit 5 }
if (!$ask) { [ordered]@{ state='done'; output='Rules for this program exist already. Windows will not ask.' } | ConvertTo-Json; exit 0 }
$file=[IO.Path]::GetFileName($full)
$does=if ($Block) { "Block connections from other devices to $file, on all networks" } else { "Allow devices on private networks to connect to $file|Block connections to it on public networks" }
$more=@{}; if ($NoWait) { $more.NoWait=$true }
& (Join-Path $PSScriptRoot 'Request-Approval.ps1') -By $By -Title "Network access for $file" -Why $Why -Does "$does|Replace earlier inbound rules for this program" -Effect "Windows Firewall does not ask about $file any more. Programs on this PC reach it either way." -Command (New-Job $full $Block) @more
exit $LASTEXITCODE
