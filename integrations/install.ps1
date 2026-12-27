$ErrorActionPreference = "Stop"
# Installs the AuthSentinel skill into Kiro (~/.kiro/skills) and Hermes (~/.hermes/skills if present).
$root = Split-Path -Parent $PSScriptRoot
$targets = @("$HOME\.kiro\skills\auth-sentinel")
if (Test-Path "$HOME\.hermes") { $targets += "$HOME\.hermes\skills\auth-sentinel" }
foreach ($t in $targets) {
    New-Item -ItemType Directory -Force $t | Out-Null
    Copy-Item "$PSScriptRoot\kiro\auth-sentinel\SKILL.md" "$t\SKILL.md" -Force
    Write-Host "Installed skill -> $t"
}
