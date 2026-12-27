<#
.SYNOPSIS
  Puts the approval window on this computer and tells every AI tool here to use it.
.DESCRIPTION
  Run it in a normal PowerShell. It asks for administrator rights once, through the window itself, because the window
  belongs in Program Files, where other programs cannot change it. Then it writes RULE.md as a marked part into the
  global rules of each AI tool that is present. Run it again to update. -Check changes nothing.
  -Inventory reports known rule locations without changing files or opening a prompt.
  -Only restricts setup to selected tool IDs. -Workspace adds the rule to an existing workspace's AGENTS.md.
  -Remove removes managed rules and can remove the window. Use -RulesOnly to keep the window.
#>
param(
    [switch]$Check, [switch]$RulesOnly, [switch]$Remove, [switch]$Inventory,
    [string]$By = 'AuthSentinel setup', [string]$HomeDir = $env:USERPROFILE,
    [string]$CommandCore = $env:CODEXCREW_HOME, [string[]]$Workspace, [string[]]$Only
)
$ErrorActionPreference='Stop'
function Get-FileSha([string]$Path) { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($Path))) }   # works under any PSModulePath
$mark='<!-- APPROVAL-WINDOW-RULE start: written by Auth_Sentinel/approval, edit RULE.md there -->','<!-- APPROVAL-WINDOW-RULE end -->'
$utf8=New-Object Text.UTF8Encoding $false
$rule=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RULE.md')).Replace("`r`n","`n").Trim()+"`n"
if (!$CommandCore) { $CommandCore=Join-Path $HomeDir '.codex-crew' }
function Entry($Id,$Name,$Root,$Relative,$Header='',$Executable='') {
    [pscustomobject]@{Id=$Id;Name=$Name;Root=$Root;Relative=$Relative;Header=$Header;Executable=$Executable}
}
$tools=@(
    (Entry Claude 'Claude Code' (Join-Path $HomeDir '.claude') 'CLAUDE.md' '' 'claude'),
    (Entry Codex 'Codex' (Join-Path $HomeDir '.codex') 'AGENTS.md' '' 'codex'),
    (Entry Antigravity 'Antigravity and Gemini CLI' (Join-Path $HomeDir '.gemini') 'GEMINI.md' '' 'gemini'),
    (Entry Kimi 'Kimi Code' (Join-Path $HomeDir '.kimi-code') 'AGENTS.md' '' 'kimi'),
    (Entry Grok 'Grok terminal' (Join-Path $HomeDir '.grok') 'AGENTS.md' '' 'grok'),
    (Entry Hermes 'Hermes' (Join-Path $HomeDir '.hermes') 'SOUL.md' '' 'hermes'),
    (Entry Copilot 'GitHub Copilot CLI' (Join-Path $HomeDir '.copilot') 'copilot-instructions.md' '' 'copilot'),
    (Entry Kiro 'Kiro' (Join-Path $HomeDir '.kiro') 'steering\approval-window.md' "---`ninclusion: always`n---`n`n"),
    (Entry VSCode 'VS Code Copilot Chat' (Join-Path $HomeDir 'AppData\Roaming\Code\User') 'prompts\approval-window.instructions.md' "---`napplyTo: '**'`ndescription: Ask for administrator rights through the approval window`n---`n`n"),
    (Entry Cursor 'Cursor' (Join-Path $HomeDir '.cursor') 'plugins\local\approval-window\rules\approval-window.mdc' "---`ndescription: Ask for administrator rights through the approval window`nalwaysApply: true`n---`n`n"),
    (Entry Shared 'Shared agent rules' (Join-Path $HomeDir '.agents') 'AGENTS.md'),
    (Entry CommandCore 'Command Core agents' (Join-Path $CommandCore 'skills') 'approval-window\SKILL.md' "---`nname: approval-window`ndescription: Ask for administrator rights on Windows through the AuthSentinel approval window. Use before any step that needs elevation, UAC, RunAs, sudo, gsudo, a service, Program Files, HKLM or an installer.`ntriggers: administrator rights, UAC, elevation, run as admin, RunAs, sudo, gsudo, install a service, Program Files`n---`n`n")
)
foreach ($root in $Workspace) {
    $absolute=Get-Item -LiteralPath $root -ErrorAction Stop
    if (!$absolute.PSIsContainer -or $absolute.PSProvider.Name -ne 'FileSystem') { throw 'Workspace must be an existing directory.' }
    $tools+=Entry Workspace 'Explicit workspace' $absolute.FullName 'AGENTS.md'
}
if ($Only) {
    $unknown=@($Only | Where-Object { $_ -notin $tools.Id })
    if ($unknown.Count) { throw "Unknown tool ID: $($unknown -join ', '). Use -Inventory to list supported IDs." }
    $tools=@($tools | Where-Object { $_.Id -in $Only })
}
$block=$mark[0]+"`n"+$rule+$mark[1]+"`n"
function Read-Rule($Tool) {
    if (!(Test-Path -LiteralPath $Tool.Root -PathType Container)) { return [pscustomobject]@{State='profile_missing'} }
    $path=Join-Path $Tool.Root $Tool.Relative
    $target=Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if ($target -and ($target.PSIsContainer -or ($target.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $target.Length -gt 524288)) {
        return [pscustomobject]@{State='manual_review';Path=$path}
    }
    $raw=if ($target) { [IO.File]::ReadAllText($path) } else { '' }
    $was=$raw.Replace("`r`n","`n")
    $a=$was.IndexOf($mark[0],[StringComparison]::Ordinal)
    $b=$was.IndexOf($mark[1],[StringComparison]::Ordinal)
    $managed=$a -ge 0 -and $b -gt $a -and $a -eq $was.LastIndexOf($mark[0],[StringComparison]::Ordinal) -and $b -eq $was.LastIndexOf($mark[1],[StringComparison]::Ordinal)
    if ((($a -ge 0 -or $b -ge 0) -and !$managed) -or ($Tool.Header -and $was -and $was -cne ($Tool.Header+$rule))) {
        return [pscustomobject]@{State='manual_review';Path=$path}
    }
    $new=if ($Tool.Header) { $Tool.Header+$rule } elseif ($managed) {
        $was.Substring(0,$a)+$block+$was.Substring($b+$mark[1].Length).TrimStart("`n")
    } elseif ($was.Trim()) { $was.TrimEnd("`n")+"`n`n"+$block } else { $block }
    [pscustomobject]@{State=$(if ($was -ceq $new) {'configured'} else {'rule_needed'});Path=$path;Raw=$raw;Was=$was;New=$new;Start=$a;End=$b;Managed=$managed}
}
if ($Inventory) {
    $items=@(foreach ($tool in $tools) {
        $state=(Read-Rule $tool).State
        if ($state -eq 'profile_missing' -and $tool.Executable -and (Get-Command $tool.Executable -CommandType Application -ErrorAction SilentlyContinue)) { $state='detected_without_profile' }
        [pscustomobject]@{id=$tool.Id;tool=$tool.Name;state=$state}
    })
    if (!$Only) {
        foreach ($desktop in @('Core Bot','Grok Bot','ChatGPT','Claude Desktop')) {
            $items += [pscustomobject]@{id=$desktop.Replace(' ','');tool=$desktop;state='host_integration_needed'}
        }
    }
    ConvertTo-Json -InputObject $items -Depth 3
    exit 0
}
$dest=Join-Path $env:ProgramFiles 'AuthSentinel\Approval'
$parts='Request-Approval.ps1','auth-sentinel.ico','RULE.md','Install.ps1'
$old=@($parts | Where-Object { $t=Join-Path $dest $_; !(Test-Path -LiteralPath $t) -or (Get-FileSha $t) -ne (Get-FileSha (Join-Path $PSScriptRoot $_)) })
$bad=0
if ($RulesOnly -or $Remove) { }
elseif (!$old.Count) { "current          the window in $dest" }
elseif ($Check) { "missing or old   the window in $dest"; $bad++ }
else {
    $attach=($parts | ForEach-Object { Join-Path $PSScriptRoot $_ }) -join '|'
    # No double quotes in this text: Windows PowerShell drops them when it starts a program.
    $job='$d=Join-Path $env:ProgramFiles ''AuthSentinel\Approval''; [void](New-Item -ItemType Directory -Force $d); foreach ($n in ''Request-Approval.ps1'',''auth-sentinel.ico'',''RULE.md'',''Install.ps1'') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $n) -Destination $d -Force -ErrorAction Stop }; ''Installed in '' + $d'
    $asker=Join-Path $PSScriptRoot 'Request-Approval.ps1'
    $out=& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $asker -By $By -Title 'Install the standard approval window' -Why 'From now on a window like this one tells you who asks for administrator rights and why, before Windows asks.' -Does 'Copy four small files to Program Files\AuthSentinel\Approval|Afterwards, without administrator rights: add the rule to use this window to the settings of your AI tools|Nothing else: no service, no start at sign-in' -Effect 'Nothing restarts. It keeps other programs from changing this window.' -Command $job -Attach $attach
    $code=$LASTEXITCODE; $out
    if ($code) { exit $code }
}
foreach ($tool in $tools) {
    $plan=Read-Rule $tool
    if ($plan.State -eq 'profile_missing') { continue }
    if ($plan.State -eq 'manual_review') { "manual review    $($tool.Name)"; $bad++; continue }
    if ($Remove) {
        if ($Check) { continue }
        if ($tool.Header) {
            if ($plan.State -eq 'configured') { Remove-Item -LiteralPath $plan.Path; "removed          $($tool.Name)" }
            continue
        }
        if (!$plan.Managed) { continue }
        $before=$plan.Was.Substring(0,$plan.Start)
        $after=$plan.Was.Substring($plan.End+$mark[1].Length).TrimStart("`n")
        if (!$after -and $before.EndsWith("`n`n")) { $before=$before.TrimEnd("`n")+"`n" }
        $new=$before+$after
    } else {
        if ($plan.State -eq 'configured') { "current          $($tool.Name)"; continue }
        if ($Check) { "missing or old   $($tool.Name)"; $bad++; continue }
        [void][IO.Directory]::CreateDirectory((Split-Path $plan.Path))
        $new=$plan.New
    }
    if ($plan.Raw.Contains("`r`n")) { $new=$new.Replace("`n","`r`n") }
    [IO.File]::WriteAllText($plan.Path,$new,$utf8)
    if ($Remove) { "removed          $($tool.Name)" } else { "written          $($tool.Name)" }
}
$cursor=Join-Path $HomeDir '.cursor'; $m="$cursor\plugins\local\approval-window\.cursor-plugin\plugin.json"
if ($Remove) {
    if ($Check -or $bad) { exit $bad }
    if ((!$Only -or 'Cursor' -in $Only) -and (Test-Path -LiteralPath $m -PathType Leaf)) {
        $expected='{"name":"approval-window","version":"1.0.0","description":"Ask for administrator rights through the approval window."}'
        if ([IO.File]::ReadAllText($m).Trim() -ceq $expected) {
            Remove-Item -LiteralPath $m
            $managedFolder=Split-Path -Parent (Split-Path -Parent $m)
            foreach ($subfolder in @((Join-Path $managedFolder 'rules'),(Join-Path $managedFolder '.cursor-plugin'),$managedFolder)) {
                $item=Get-Item -LiteralPath $subfolder -Force -ErrorAction SilentlyContinue
                if ($item -and $item.PSIsContainer -and !($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    try { [IO.Directory]::Delete($item.FullName,$false) } catch [IO.IOException] {}
                }
            }
        }
    }
    if ($RulesOnly -or $Only -or $Workspace -or !(Test-Path -LiteralPath $dest)) { exit 0 }
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Request-Approval.ps1') -By $By -Title 'Remove the standard approval window' -Why 'You asked to uninstall it.' -Does 'Delete the folder Program Files\AuthSentinel\Approval|Keep the results of earlier requests in Program Files\AuthSentinel\Runs' -Effect 'Nothing restarts. Windows prompts come without an explanation again.' -Command 'Remove-Item -LiteralPath (Join-Path $env:ProgramFiles ''AuthSentinel\Approval'') -Recurse -Force -ErrorAction Stop; ''Removed'''
    exit $LASTEXITCODE
}
if (!$Check -and (!$Only -or 'Cursor' -in $Only) -and (Test-Path -LiteralPath $cursor) -and !(Test-Path -LiteralPath $m)) { [void][IO.Directory]::CreateDirectory((Split-Path $m)); [IO.File]::WriteAllText($m,"{`"name`":`"approval-window`",`"version`":`"1.0.0`",`"description`":`"Ask for administrator rights through the approval window.`"}`n",$utf8) }
if ($bad) { exit 1 }
