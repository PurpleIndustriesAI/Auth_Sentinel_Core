<#
.SYNOPSIS
  Puts the approval window on this computer and tells every AI tool here to use it.
.DESCRIPTION
  Run it in a normal PowerShell. It asks for administrator rights once, through the window itself, because the window
  belongs in Program Files, where other programs cannot change it. Then it writes RULE.md as a marked part into the
  global rules of each AI tool that is present. Run it again to update. -Check changes nothing.
  -Remove takes the rule out of every AI tool again and asks to delete the window from Program Files. Your own text stays.
#>
param([switch]$Check, [switch]$RulesOnly, [switch]$Remove, [string]$By = 'AuthSentinel setup', [string]$HomeDir = $env:USERPROFILE)
$ErrorActionPreference='Stop'
function Get-FileSha([string]$Path) { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($Path))) }   # works under any PSModulePath
$dest=Join-Path $env:ProgramFiles 'AuthSentinel\Approval'
$parts='Request-Approval.ps1','Request-NetworkAccess.ps1','auth-sentinel.ico','RULE.md','Install.ps1'
$old=@($parts | Where-Object { $t=Join-Path $dest $_; !(Test-Path -LiteralPath $t) -or (Get-FileSha $t) -ne (Get-FileSha (Join-Path $PSScriptRoot $_)) })
$bad=0
if ($RulesOnly -or $Remove) { }
elseif (!$old.Count) { "current          the window in $dest" }
elseif ($Check) { "missing or old   the window in $dest"; $bad++ }
else {
    $attach=($parts | ForEach-Object { Join-Path $PSScriptRoot $_ }) -join '|'
    # No double quotes in this text: Windows PowerShell drops them when it starts a program.
    $job='$d=Join-Path $env:ProgramFiles ''AuthSentinel\Approval''; [void](New-Item -ItemType Directory -Force $d); foreach ($n in ''Request-Approval.ps1'',''Request-NetworkAccess.ps1'',''auth-sentinel.ico'',''RULE.md'',''Install.ps1'') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $n) -Destination $d -Force -ErrorAction Stop }; ''Installed in '' + $d'
    $asker=Join-Path $PSScriptRoot 'Request-Approval.ps1'
    $out=& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $asker -By $By -Title 'Install the standard approval window' -Why 'From now on a window like this one tells you who asks for administrator rights and why, before Windows asks.' -Does 'Copy five small files to Program Files\AuthSentinel\Approval|Afterwards, without administrator rights: add the rule to use this window to the settings of your AI tools|Nothing else: no service, no start at sign-in' -Effect 'Nothing restarts. It keeps other programs from changing this window.' -Command $job -Attach $attach
    $code=$LASTEXITCODE; $out
    if ($code) { exit $code }
}
$mark='<!-- APPROVAL-WINDOW-RULE start: written by Auth_Sentinel/approval, edit RULE.md there -->','<!-- APPROVAL-WINDOW-RULE end -->'
$utf8=New-Object Text.UTF8Encoding $false
$rule=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RULE.md')).Replace("`r`n","`n").Trim()+"`n"
# OpenCode reads the Claude file. A tool is present when the first folder of its path exists.
$tools=@(
    @('Claude Code, Claude desktop, OpenCode','.claude','CLAUDE.md',''), @('Codex','.codex','AGENTS.md',''), @('Gemini CLI, Antigravity','.gemini','GEMINI.md',''),
    @('GitHub Copilot CLI','.copilot','copilot-instructions.md',''), @('Hermes','.hermes','SOUL.md',''), @('Grok terminal','.grok','AGENTS.md',''),
    @('Kiro, Command Core agents','.kiro','steering\approval-window.md',"---`ninclusion: always`n---`n`n"),
    @('VS Code Copilot Chat','AppData\Roaming\Code\User','prompts\approval-window.instructions.md',"---`napplyTo: '**'`ndescription: Ask for administrator rights through the approval window`n---`n`n"),
    @('Cursor','.cursor','plugins\local\approval-window\rules\approval-window.mdc',"---`ndescription: Ask for administrator rights through the approval window`nalwaysApply: true`n---`n`n"))
foreach ($t in $tools) {
    $base=Join-Path $HomeDir $t[1]; if (!(Test-Path -LiteralPath $base)) { continue }
    $path=Join-Path $base $t[2]; $raw=if (Test-Path -LiteralPath $path) { [IO.File]::ReadAllText($path) } else { '' }
    $was=$raw.Replace("`r`n","`n")
    if ($Remove) {
        if (!$raw) { continue }
        if ($t[3]) { Remove-Item -LiteralPath $path; "removed          $($t[0])"; continue }
        $a=$was.IndexOf($mark[0]); $b=$was.IndexOf($mark[1]); if ($a -lt 0 -or $b -lt $a) { continue }
        $new=($was.Substring(0,$a).TrimEnd("`n")+"`n`n"+$was.Substring($b+$mark[1].Length).TrimStart("`n")).Trim("`n"); if ($new) { $new+="`n" }
        if ($raw.Contains("`r`n")) { $new=$new.Replace("`n","`r`n") }
        [IO.File]::WriteAllText($path,$new,$utf8); "removed          $($t[0])"; continue
    }
    if ($t[3]) { $new=$t[3]+$rule } else {
        $block=$mark[0]+"`n"+$rule+$mark[1]+"`n"; $a=$was.IndexOf($mark[0]); $b=$was.IndexOf($mark[1])
        $new=if ($a -ge 0 -and $b -gt $a) { $was.Substring(0,$a)+$block+$was.Substring($b+$mark[1].Length).TrimStart("`n") } elseif ($was.Trim()) { $was.TrimEnd("`n")+"`n`n"+$block } else { $block }
    }
    if ($new -ceq $was) { "current          $($t[0])"; continue }
    if ($Check) { "missing or old   $($t[0])"; $bad++; continue }
    [void][IO.Directory]::CreateDirectory((Split-Path $path))
    if ($raw.Contains("`r`n")) { $new=$new.Replace("`n","`r`n") }
    [IO.File]::WriteAllText($path,$new,$utf8); "written          $($t[0])"
}
$cursor=Join-Path $HomeDir '.cursor'; $m="$cursor\plugins\local\approval-window\.cursor-plugin\plugin.json"
if ($Remove) {
    if (Test-Path -LiteralPath $m) { Remove-Item -LiteralPath (Join-Path $cursor 'plugins\local\approval-window') -Recurse }
    if ($RulesOnly -or !(Test-Path -LiteralPath $dest)) { exit 0 }
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Request-Approval.ps1') -By $By -Title 'Remove the standard approval window' -Why 'You asked to uninstall it.' -Does 'Delete the folder Program Files\AuthSentinel\Approval|Keep the results of earlier requests in Program Files\AuthSentinel\Runs' -Effect 'Nothing restarts. Windows prompts come without an explanation again.' -Command 'Remove-Item -LiteralPath (Join-Path $env:ProgramFiles ''AuthSentinel\Approval'') -Recurse -Force -ErrorAction Stop; ''Removed'''
    exit $LASTEXITCODE
}
if (!$Check -and (Test-Path -LiteralPath $cursor) -and !(Test-Path -LiteralPath $m)) { [void][IO.Directory]::CreateDirectory((Split-Path $m)); [IO.File]::WriteAllText($m,"{`"name`":`"approval-window`",`"version`":`"1.0.0`",`"description`":`"Ask for administrator rights through the approval window.`"}`n",$utf8) }
if ($bad) { exit 1 }
