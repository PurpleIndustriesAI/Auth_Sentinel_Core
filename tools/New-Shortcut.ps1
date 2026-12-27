# Create AuthSentinel Start Menu shortcut with AppUserModelID and high-res icon
param(
    [string]$AppId = 'PurpleIndustriesAI.AuthSentinel',
    [string]$Description = 'AuthSentinel - Windows Hello, UAC & Credential Approval Watchdog'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$script = Join-Path $root "AuthSentinel.pyw"
$icon = Join-Path $root "assets\auth-sentinel.ico"
$shortcutDir = [Environment]::GetFolderPath('Programs')
$shortcutPath = Join-Path $shortcutDir "AuthSentinel.lnk"

# Determine target executable
$pythonw = Join-Path (Split-Path -Parent (Get-Command python.exe).Source) "pythonw.exe"
$distExe = Join-Path $root "dist\AuthSentinel\AuthSentinel.exe"

$targetExe = $pythonw
$targetArgs = "`"$script`""
if (Test-Path $distExe) {
    $targetExe = $distExe
    $targetArgs = ""
}

$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($shortcutPath)
$lnk.TargetPath = $targetExe
$lnk.Arguments = $targetArgs
$lnk.WorkingDirectory = $root
$lnk.IconLocation = "$icon,0"
$lnk.Description = $Description
$lnk.WindowStyle = 1
$lnk.Save()

Write-Host "Created Start Menu Shortcut: $shortcutPath -> $targetExe"
