<#
.SYNOPSIS
  The standard way to ask the person at this computer for administrator rights.

.DESCRIPTION
  Shows a window that says who asks, why, and what will happen, with the exact script one click away.
  Only after Continue does Windows show its own approval (UAC). The window never approves anything itself.
  The script and its files are fixed by SHA-256 when the request is made: if they change, nothing runs.
  Needs only Windows PowerShell 5.1. Prints one JSON object. See docs/approval_window.md.

  Exit codes: 0 done, 1 the script failed, 2 declined, 3 not now, 4 still waiting for the person, 5 bad request.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File Request-Approval.ps1 -By "Claude Code" -Title "Install the screen helper" -Why "The local screen comes back in its own size." -Does "Copy one program to Program Files|Change one line in sunshine.conf" -Effect "Your stream keeps running." -Script C:\work\install.ps1 -Attach "C:\work\helper.exe"
#>
[CmdletBinding(PositionalBinding=$false)]
param(
    [string]$By, [string]$Title, [string]$Why,
    [string]$Does,            # what will happen, items separated by |
    [string]$Effect,          # what the person will notice, or "Nothing restarts."
    [string]$Script,          # a .ps1 file ...
    [string]$Command,         # ... or the script text itself
    [string]$Attach,          # files the script needs, separated by |; they are placed beside it
    [switch]$NoWait,
    [int]$WaitSeconds = 540,
    [string]$Status, [string]$Resume, [string]$Window,
    [switch]$Pending,
    [switch]$Library          # defines the functions only, for the tests
)
$ErrorActionPreference = 'Stop'
$Store = Join-Path $env:USERPROFILE '.authsentinel\approvals'   # not LocalAppData: Store apps see a private copy of that
$RunRoot = Join-Path $env:ProgramFiles 'AuthSentinel\Runs'      # only administrators can write here
$Utf8 = New-Object Text.UTF8Encoding $false

function Get-Sha([byte[]]$Bytes) { $h=[Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','') } finally { $h.Dispose() } }

# Not Get-FileHash: Windows PowerShell cannot find that one when a PowerShell 7 further up started the asking tool.
function Get-FileSha([string]$Path) { $h=[Security.Cryptography.SHA256]::Create(); $f=[IO.File]::OpenRead($Path); try { [BitConverter]::ToString($h.ComputeHash($f)).Replace('-','') } finally { $f.Dispose(); $h.Dispose() } }

# One line of plain text: no control characters and nothing that can reorder what is shown.
function Get-Line([string]$Text, [int]$Limit, [string]$Name) {
    $t = ([regex]::Replace("$Text", '[\p{C}\u2028\u2029]+', ' ')).Trim()
    if (!$t) { throw "$Name is missing." }
    if ($t.Length -gt $Limit) { throw "$Name is longer than $Limit characters." }
    $t
}
# Script text for the details view: hidden characters are written out, so what is read is what runs.
function Get-Visible([string]$Text) {
    $t = $Text.Replace("`r`n","`n").Replace("`r","`n")
    [regex]::Replace($t, '[\p{C}\u2028\u2029-[\n\t]]', { param($m) '[U+{0:X4}]' -f [int][char]$m.Value }).Replace("`n","`r`n")
}
function Get-Quoted([string]$Text) { "'" + $Text.Replace("'","''").Replace([string][char]0x2018,[string][char]0x2018*2).Replace([string][char]0x2019,[string][char]0x2019*2).Replace([string][char]0x201A,[string][char]0x201A*2).Replace([string][char]0x201B,[string][char]0x201B*2) + "'" }
function Write-Json([string]$Path, $Value) {
    $tmp = "$Path.$PID.tmp"
    [IO.File]::WriteAllText($tmp, ($Value | ConvertTo-Json -Depth 6), $Utf8)
    for ($i=0;;$i++) { try { Move-Item -LiteralPath $tmp -Destination $Path -Force; return } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 50 } }
}
function Read-Json([string]$Path) {
    for ($i=0;;$i++) { try { return [IO.File]::ReadAllText($Path) | ConvertFrom-Json } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 50 } }
}
function Get-Folder([string]$Id) { if ($Id -notmatch '^AS-[0-9A-F]{8}$') { throw 'That is not a request number.' }; $d=Join-Path $Store $Id; if (!(Test-Path -LiteralPath "$d\request.json")) { throw "Request $Id does not exist." }; $d }
function Set-State([string]$Id, [string]$State, [hashtable]$More=@{}) {
    $s=[ordered]@{ id=$Id; state=$State; at=[DateTime]::UtcNow.ToString('o'); window=$PID }
    foreach ($k in $More.Keys) { $s[$k]=$More[$k] }
    Write-Json (Join-Path (Join-Path $Store $Id) 'state.json') $s
}
function Test-Window($State) {
    if (!$State.window) { return $false }
    $p=Get-Process -Id $State.window -ErrorAction SilentlyContinue
    if (!$p) { return $false }
    try { $p.StartTime.ToUniversalTime() -le [DateTime]::Parse($State.at).ToUniversalTime().AddSeconds(1) } catch { $false }
}
# The program that really started this request, as Windows reports it. Shells are skipped.
function Get-Starter {
    $id=$PID; $shells='powershell.exe','pwsh.exe','cmd.exe','bash.exe','sh.exe','conhost.exe','python.exe','pythonw.exe','node.exe','timeout.exe','env.exe','cscript.exe','wscript.exe'
    for ($i=0; $i -lt 12; $i++) {
        $p=Get-CimInstance Win32_Process -Filter "ProcessId=$id" -Property Name,ParentProcessId -ErrorAction SilentlyContinue
        if (!$p) { break }
        if ($shells -notcontains $p.Name) { return (Get-Line $p.Name 80 'Program') }
        $id=$p.ParentProcessId
    }
    'an unknown program'
}

# What runs with administrator rights. It is one text, fixed by one hash, that carries the hash of every file.
function New-Job([string]$Id, [string]$ScriptText, [object[]]$Files, [string]$Root, [string]$Reader) {
    $list = foreach ($f in $Files) { "@{Name=$(Get-Quoted $f.name);From=$(Get-Quoted $f.path);Hash='$($f.sha256)'}" }
    $data = "`$id='$Id'; `$root=$(Get-Quoted $Root); `$reader='$Reader'; `$files=@($($list -join ','));`r`n`$text=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String($Utf8.GetBytes($ScriptText)))'))`r`n"
    $data + @'
$ErrorActionPreference='Stop'
$sys=[Environment]::SystemDirectory
$env:PSModulePath="$env:ProgramFiles\WindowsPowerShell\Modules;$sys\WindowsPowerShell\v1.0\Modules"
$dir=[IO.Path]::Combine($root,$id)
if ([IO.Directory]::Exists($dir)) { exit 88 }
[void][IO.Directory]::CreateDirectory($root)
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$full=@('S-1-5-18','S-1-5-32-544'); if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)) { $full+=$me }
foreach ($s in $full) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $s),'FullControl','ContainerInherit,ObjectInherit','None','Allow')) }
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $reader),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
[void][IO.Directory]::CreateDirectory($dir,$acl)
$work=[IO.Path]::Combine($dir,'work'); [void][IO.Directory]::CreateDirectory($work)
$start=[DateTime]::UtcNow; $code=1; $why=''
$log=[IO.Path]::Combine($dir,'output.log')
try {
    foreach ($f in $files) {
        $to=[IO.Path]::Combine($work,$f.Name); [IO.File]::Copy($f.From,$to)
        $h=[Security.Cryptography.SHA256]::Create(); $s=[IO.File]::OpenRead($to)
        try { $got=[BitConverter]::ToString($h.ComputeHash($s)).Replace('-','') } finally { $s.Dispose(); $h.Dispose() }
        if ($got -ne $f.Hash) { $code=87; throw "$($f.Name) changed after the request was made. Nothing was run." }
    }
    $run=[IO.Path]::Combine($work,'approved.ps1'); [IO.File]::WriteAllText($run,$text,(New-Object Text.UTF8Encoding $true))
    [IO.Directory]::SetCurrentDirectory($work); Set-Location -LiteralPath $work
    $ErrorActionPreference='Continue'
    & "$sys\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $run *>&1 | ForEach-Object { "$_" } | Out-File -LiteralPath $log -Encoding utf8 -Width 300
    $code=$LASTEXITCODE
} catch { $why="$($_.Exception.Message)"; if ($code -eq 0) { $code=1 } }
$r=[ordered]@{ id=$id; exit_code=$code; error=$why; started=$start.ToString('o'); finished=[DateTime]::UtcNow.ToString('o') }
[IO.File]::WriteAllText([IO.Path]::Combine($dir,'result.json'),($r|ConvertTo-Json),(New-Object Text.UTF8Encoding $false))
exit $code
'@
}
# The command Windows shows under "Show more details". The title comes first, so it can be compared with the window.
function Get-Bootstrap([string]$Id, [string]$Title, [string]$Job, [string]$Hash) {
    $label = [regex]::Replace($Title, '[^A-Za-z0-9 .,_()-]', '')
    $path = Get-Quoted $Job
    if ($path.Contains('"')) { throw 'The request folder has an unusable name.' }
    "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"<# AuthSentinel ${Id}: $label #> `$b=[IO.File]::ReadAllBytes($path); `$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(`$b)).Replace('-',''); if (`$h -ne '$Hash') { exit 87 }; & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString(`$b)))`""
}

function New-Request {
    if ([bool]$Script -eq [bool]$Command) { throw 'Give -Script or -Command, one of them.' }
    if ($Script) {
        $Script=(Resolve-Path -LiteralPath $Script).ProviderPath
        if ([IO.Path]::GetExtension($Script) -ne '.ps1') { throw 'The script must be a .ps1 file.' }
        $text=[IO.File]::ReadAllText($Script)
    } else { $text=$Command }
    if (!$text.Trim() -or $text.Length -gt 1MB) { throw 'The script is empty or too large.' }
    $files=@(); $names=@{ 'approved.ps1'=1 }
    foreach ($a in @($Attach -split '\|' | Where-Object { $_.Trim() })) {
        $p=(Resolve-Path -LiteralPath $a.Trim()).ProviderPath
        if (!(Test-Path -LiteralPath $p -PathType Leaf)) { throw "Not a file: $a" }
        $n=[IO.Path]::GetFileName($p); if ($names[$n]) { throw "Two files are called $n." }; $names[$n]=1
        $files+=[pscustomobject]@{ name=$n; path=$p; sha256=(Get-FileSha $p) }
    }
    $does=@($Does -split '\|' | Where-Object { $_.Trim() } | ForEach-Object { Get-Line $_ 160 'A -Does item' })
    if (!$does.Count -or $does.Count -gt 8) { throw 'Say what will happen with -Does: 1 to 8 items separated by |.' }
    $r=[ordered]@{ id=''; key=''; by=(Get-Line $By 60 '-By'); started_from=(Get-Starter); title=(Get-Line $Title 90 '-Title'); why=(Get-Line $Why 400 '-Why')
        does=$does; effect=(Get-Line $Effect 240 '-Effect'); files=$files; made=[DateTime]::UtcNow.ToString('o') }
    $r.key=Get-Sha $Utf8.GetBytes((@($r.by,$r.title,$r.why,$r.effect,$text)+$does+@($files|ForEach-Object{$_.name+$_.sha256})) -join "`0")
    # The same question again, for example after a tool was restarted, uses the window that is already open.
    foreach ($d in @(Get-ChildItem -LiteralPath $Store -Directory -ErrorAction SilentlyContinue)) {
        try { $o=Read-Json "$($d.FullName)\request.json"; $s=Read-Json "$($d.FullName)\state.json" } catch { continue }
        if ($o.key -eq $r.key -and 'waiting','asking_windows','running' -contains $s.state -and (Test-Window $s)) { return $o.id }
    }
    $r.id='AS-'+(Get-Sha ([Guid]::NewGuid().ToByteArray())).Substring(0,8)
    $dir=Join-Path $Store $r.id; [void][IO.Directory]::CreateDirectory($dir)
    $job=[byte[]]$Utf8.GetBytes((New-Job $r.id $text $files $RunRoot ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)))
    [IO.File]::WriteAllBytes("$dir\job.ps1",$job); [IO.File]::WriteAllText("$dir\script.txt",$text,$Utf8)
    $r.job_sha256=Get-Sha $job
    Write-Json "$dir\request.json" $r
    Set-State $r.id 'not_now' @{ window=0 }
    $r.id
}
function Open-Window([string]$Id) {
    $s=Read-Json "$(Get-Folder $Id)\state.json"
    if ('waiting','asking_windows','running' -contains $s.state -and (Test-Window $s)) { return }
    if ('done','failed' -contains $s.state) { throw "Request $Id already ran. Make a new one." }
    # Headless console: no terminal window flashes up.
    $i=New-Object Diagnostics.ProcessStartInfo "$env:SystemRoot\System32\conhost.exe","--headless `"$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -STA -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Window $Id"
    # Started through the shell, so the window does not hold the output of the tool that asked. That tool would wait for it.
    $i.UseShellExecute=$true; $i.WindowStyle='Hidden'
    $modules=$env:PSModulePath; $env:PSModulePath=$null      # a PowerShell 7 path breaks 5.1
    try { [void][Diagnostics.Process]::Start($i) } finally { $env:PSModulePath=$modules }
    $end=[DateTime]::UtcNow.AddSeconds(30)
    while ((Read-Json "$(Get-Folder $Id)\state.json").at -eq $s.at) { if ([DateTime]::UtcNow -gt $end) { throw 'The approval window did not open.' }; Start-Sleep -Milliseconds 150 }
}
function Get-Report([string]$Id) {
    $dir=Get-Folder $Id; $q=Read-Json "$dir\request.json"; $s=Read-Json "$dir\state.json"; $state=$s.state
    if ('waiting','asking_windows' -contains $state -and !(Test-Window $s)) { $state='not_now' }
    if ($state -eq 'running' -and !(Test-Window $s)) { $state='unknown' }
    $o=[ordered]@{ id=$Id; state=$state; title=$q.title }
    $run=Join-Path $RunRoot $Id
    if (Test-Path -LiteralPath "$run\result.json") {
        $r=Read-Json "$run\result.json"; $o.state=if ($r.exit_code -eq 0) {'done'} else {'failed'}; $o.exit_code=$r.exit_code
        if ($r.error) { $o.error=$r.error }
        if (Test-Path -LiteralPath "$run\output.log") { $t=[IO.File]::ReadAllText("$run\output.log").Trim(); $o.output=if ($t.Length -gt 6000) { '...'+$t.Substring($t.Length-6000) } else { $t }; $o.log="$run\output.log" }
    } elseif ($s.error) { $o.error=$s.error }
    $o.next=switch ($o.state) {
        'done' {'Approved and finished.'}
        'failed' {'Read the output, fix the cause, then make a new request.'}
        'declined' {'The person said no. Do not ask again unless they bring it up. Go on with what needs no administrator rights.'}
        'not_now' {"Go on with other work. Ask again only when the person is ready, with -Resume $Id."}
        'unknown' {'The window closed while the script ran. Check the effect before you repeat anything.'}
        default {"The window is open. Go on with other work and check later with -Status $Id."}
    }
    $o
}
function Get-Code($Report) { switch ($Report.state) { 'done' {0} 'failed' {1} 'unknown' {1} 'declined' {2} 'not_now' {3} default {4} } }

# A side screen when there is one, so the window never covers what the person is doing on the main screen.
function Get-Place([object[]]$Screens) { $side=@($Screens | Where-Object { !$_.Primary }); if ($side.Count) { $side[0] } else { @($Screens)[0] } }

function Get-ApprovalBounds($Area, [int]$Width, [int]$Height) {
    $width = [Math]::Min($Width, $Area.Width)
    $height = [Math]::Min($Height, $Area.Height)
    return [pscustomobject]@{
        X = $Area.Left + [int](($Area.Width - $width) / 2)
        Y = $Area.Top + [int](($Area.Height - $height) / 2)
        Width = $width
        Height = $height
    }
}

function Set-ApprovalPanels($Form, $Scroll, $Buttons) {
    $Scroll.Dock = 'Fill'
    $Scroll.AutoScroll = $true
    $Buttons.Dock = 'Bottom'
    $Form.Controls.Add($Scroll)
    $Form.Controls.Add($Buttons)
}

function Show-Window([string]$Id) {
    $dir=Get-Folder $Id; $q=Read-Json "$dir\request.json"
    Set-State $Id 'waiting'
    Add-Type -Namespace AS -Name Native -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(IntPtr h,int a,ref int v,int s);'
    [void][AS.Native]::SetProcessDPIAware()
    Add-Type -AssemblyName System.Windows.Forms,System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    # On top of other windows, but it never takes the keyboard from a game or a text. 8 is WS_EX_TOPMOST: the TopMost property would activate it.
    Add-Type -ReferencedAssemblies System.Windows.Forms -TypeDefinition 'namespace AS { public class QuietForm : System.Windows.Forms.Form { protected override bool ShowWithoutActivation { get { return true; } } protected override System.Windows.Forms.CreateParams CreateParams { get { var c = base.CreateParams; c.ExStyle |= 8; return c; } } } }'
    $g=[Drawing.Graphics]::FromHwnd([IntPtr]::Zero); $z=$g.DpiX/96; $g.Dispose()
    function Px([int]$n) { [int]($n*$z) }
    $c={ param($h) [Drawing.ColorTranslator]::FromHtml($h) }     # the colours of the AuthSentinel app
    $dark=&$c '#0d1117'; $card=&$c '#161b22'; $line=&$c '#30363d'; $fg=&$c '#f0f6fc'; $dim=&$c '#8b949e'; $blue=&$c '#58a6ff'; $green=&$c '#238636'; $yellow=&$c '#d29922'
    $f=New-Object AS.QuietForm
    $f.Text="AuthSentinel - approval $Id"; $f.StartPosition='Manual'; $f.FormBorderStyle='FixedDialog'; $f.MaximizeBox=$false
    $f.BackColor=$dark; $f.ForeColor=$fg; $f.AutoScaleMode='None'; $f.KeyPreview=$true
    $area=(Get-Place ([Windows.Forms.Screen]::AllScreens)).WorkingArea
    $maxWidth=[Math]::Min((Px 680),$area.Width)
    $f.Width=$maxWidth
    $ico=Join-Path $PSScriptRoot 'auth-sentinel.ico'; if (Test-Path -LiteralPath $ico) { $f.Icon=New-Object Drawing.Icon $ico }
    $p=New-Object Windows.Forms.FlowLayoutPanel; $p.FlowDirection='TopDown'; $p.WrapContents=$false; $p.AutoSize=$true; $p.AutoSizeMode='GrowAndShrink'
    $pad=Px 18
    $p.Padding=New-Object Windows.Forms.Padding $pad
    $wide=[Math]::Max(1,$f.ClientSize.Width-2*$pad-[Windows.Forms.SystemInformation]::VerticalScrollBarWidth)
    $p.MaximumSize=New-Object Drawing.Size ($wide+2*$pad),0
    $scroll=New-Object Windows.Forms.Panel
    $scroll.Controls.Add($p)
    $add={ param($text,$size,$color,$bold,$top)
        $l=New-Object Windows.Forms.Label; $l.UseMnemonic=$false; $l.AutoSize=$true; $l.MaximumSize=New-Object Drawing.Size $wide,0
        $l.Font=New-Object Drawing.Font 'Segoe UI',$size,([Drawing.FontStyle]$(if ($bold) {'Bold'} else {'Regular'})); $l.ForeColor=$color; $l.Text=$text
        $l.Margin=New-Object Windows.Forms.Padding 0,(Px $top),0,0; $p.Controls.Add($l); $l }
    [void](&$add $q.title 16 $fg $true 0)
    [void](&$add "$($q.by) asks for administrator rights (started from $($q.started_from))" 10 $dim $false 4)
    [void](&$add 'Why' 10 $blue $true 14); [void](&$add $q.why 11 $fg $false 2)
    [void](&$add 'What it will do' 10 $blue $true 12)
    foreach ($d in $q.does) { [void](&$add ([string][char]0x2022+'  '+$d) 11 $fg $false 2) }
    [void](&$add 'What you will notice' 10 $blue $true 12); [void](&$add $q.effect 11 $fg $false 2)
    $box=New-Object Windows.Forms.TextBox; $box.Multiline=$true; $box.ReadOnly=$true; $box.ScrollBars='Vertical'; $box.WordWrap=$true; $box.MaxLength=0; $box.Visible=$false; $box.TabStop=$false
    $box.Size=New-Object Drawing.Size $wide,(Px 220); $box.Font=New-Object Drawing.Font 'Consolas',9; $box.BackColor=$card; $box.ForeColor=$fg; $box.BorderStyle='FixedSingle'; $box.Margin=New-Object Windows.Forms.Padding 0,(Px 8),0,0
    # The text shown is taken from the job that will run, not from the readable copy beside it.
    $bytes=[IO.File]::ReadAllBytes("$dir\job.ps1"); $job=[Text.Encoding]::UTF8.GetString($bytes)
    $intact=(Get-Sha $bytes) -eq $q.job_sha256 -and $job -match "FromBase64String\('([A-Za-z0-9+/=]+)'\)"
    if ($intact) {
        $shown=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Matches[1]))
        $box.Text=(@("Fixed by SHA-256 $($q.job_sha256)")+@($q.files|ForEach-Object{"File: $($_.name)   from $(Get-Visible $_.path)   SHA-256 $($_.sha256)"})+@('',(Get-Visible $shown))) -join "`r`n"
    }
    $link=New-Object Windows.Forms.Button; $link.Text='Show the exact script'; $link.AutoSize=$true; $link.AutoSizeMode='GrowAndShrink'; $link.FlatStyle='Flat'; $link.FlatAppearance.BorderSize=0; $link.ForeColor=$blue; $link.Cursor='Hand'
    $link.Font=New-Object Drawing.Font 'Segoe UI',10,([Drawing.FontStyle]'Underline'); $link.Margin=New-Object Windows.Forms.Padding 0,(Px 10),0,0
    $link.Add_Click({ $box.Visible=!$box.Visible; $link.Text=if ($box.Visible) {'Hide the exact script'} else {'Show the exact script'}; $p.PerformLayout(); if ($box.Visible) { $scroll.ScrollControlIntoView($box) } })
    $p.Controls.Add($link); $p.Controls.Add($box)
    $note=&$add "After Continue, Windows asks for `"Windows PowerShell`". Under `"Show more details`" it must say $Id. If Windows ever asks and no window like this came first, choose No." 10 $yellow $false 14
    $row=New-Object Windows.Forms.FlowLayoutPanel; $row.FlowDirection='RightToLeft'; $row.WrapContents=$false
    $row.Height=Px 60; $row.Padding=New-Object Windows.Forms.Padding (Px 4)
    $buttonWidth=[Math]::Max(1,[Math]::Min((Px 148),[Math]::Floor(($f.ClientSize.Width-(Px 32))/3)))
    $btn={ param($text,$back,$w) $b=New-Object Windows.Forms.Button; $b.Text=$text; $b.Size=New-Object Drawing.Size $w,(Px 46); $b.FlatStyle='Flat'; $b.FlatAppearance.BorderColor=$line; $b.BackColor=$back; $b.ForeColor=$fg; $b.Font=New-Object Drawing.Font 'Segoe UI',12; $row.Controls.Add($b); $b }
    $go=&$btn 'Continue' $green $buttonWidth; $later=&$btn 'Not now' $card $buttonWidth; $no=&$btn 'Decline' $card $buttonWidth
    Set-ApprovalPanels $f $scroll $row
    $script:end='not_now'; $script:proc=$null; $f.CancelButton=$later
    if (!$intact) { $go.Enabled=$false; $note.Text='The request changed after it was made, so it cannot run.' ; $script:end='error' }
    $no.Add_Click({ $script:end='declined'; $f.Close() }); $later.Add_Click({ $f.Close() })
    $go.Add_Click({
        $go.Enabled=$false; $later.Enabled=$false; $no.Enabled=$false; $note.Text='Windows is asking now.'; $f.Refresh()
        Set-State $Id 'asking_windows'
        try {
            $i=New-Object Diagnostics.ProcessStartInfo "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe",(Get-Bootstrap $Id $q.title "$dir\job.ps1" $q.job_sha256)
            $i.Verb='runas'; $i.UseShellExecute=$true; $i.WindowStyle='Hidden'; $i.WorkingDirectory="$env:SystemRoot\System32"; $i.ErrorDialogParentHandle=$f.Handle
            $script:proc=[Diagnostics.Process]::Start($i); $script:end='running'; $f.Close()
        } catch {
            Set-State $Id 'waiting'
            $note.Text='Windows did not get a Yes, so nothing was changed. Choose Continue to try again, Not now to leave it for later, or Decline.'
            $go.Enabled=$true; $later.Enabled=$true; $no.Enabled=$true
        }
    })
    $f.ActiveControl=$later
    $preferredHeight=$p.GetPreferredSize([Drawing.Size]::Empty).Height+$row.Height+($f.Height-$f.ClientSize.Height)
    $bounds=Get-ApprovalBounds $area $maxWidth ([Math]::Max((Px 230),$preferredHeight))
    $f.SetBounds($bounds.X,$bounds.Y,$bounds.Width,$bounds.Height)
    $f.Add_Shown({ $on=1; [void][AS.Native]::DwmSetWindowAttribute($f.Handle,20,[ref]$on,4) })
    [Windows.Forms.Application]::Run($f)
    if ($script:end -ne 'running') { Set-State $Id $script:end $(if ($intact) {@{}} else {@{error='The request changed after it was made. Nothing was run.'}}); return }
    Set-State $Id 'running'
    $script:proc.WaitForExit(); $code=$script:proc.ExitCode; $more=@{ exit_code=$code }
    if ($code -eq 87) { $more.error='The request or a file changed after it was made. Nothing was run.' }
    if ($code -eq 88) { $more.error='This request already ran once.' }
    Set-State $Id $(if ($code -eq 0) {'done'} else {'failed'}) $more
}

if ($Library) { return }
try {
    if ($Window) { Show-Window $Window; exit 0 }
    if ($Pending) {
        $all=@(Get-ChildItem -LiteralPath $Store -Directory -ErrorAction SilentlyContinue | ForEach-Object { try { Get-Report $_.Name } catch { } } | Where-Object { 'waiting','asking_windows','running','not_now' -contains $_.state })
        ConvertTo-Json -InputObject $all -Depth 4; exit 0
    }
    if ($Status) { $id=$Status; $NoWait=$true }
    elseif ($Resume) { $id=$Resume; Open-Window $id }
    else { $id=New-Request; Open-Window $id }
    $end=[DateTime]::UtcNow.AddSeconds([Math]::Max(0,$WaitSeconds)); $r=Get-Report $id
    while (!$NoWait -and (Get-Code $r) -eq 4 -and [DateTime]::UtcNow -lt $end) { Start-Sleep -Milliseconds 400; $r=Get-Report $id }
    $r | ConvertTo-Json -Depth 4; exit (Get-Code $r)
} catch { [ordered]@{ state='bad_request'; error="$($_.Exception.Message)" } | ConvertTo-Json; exit 5 }
