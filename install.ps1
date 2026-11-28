# Installs free-limit-fallback into the current user's global OpenCode plugin directory.
$ErrorActionPreference = "Stop"

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
$configHome = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $env:USERPROFILE ".config" }
$target = Join-Path $configHome "opencode\plugins"
New-Item -ItemType Directory -Force $target | Out-Null

Copy-Item (Join-Path $source "free-limit-fallback.ts") $target -Force

$routesTarget = Join-Path $target "free-limit-fallback.routes.json"
if (Test-Path $routesTarget) {
    Write-Host "Routes file already exists, left untouched: $routesTarget"
}
else {
    Copy-Item (Join-Path $source "free-limit-fallback.routes.json") $routesTarget
    Write-Host "Routes template installed: $routesTarget"
}

Write-Host ""
Write-Host "Plugin installed to: $target"
Write-Host ""
Write-Host "Tip: setup.ps1 in this folder also adds a paid provider, stores the API key"
Write-Host "     and can configure + test the automatic fallback. Use it for a full setup."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Configure your paid provider and API key in $(Join-Path $configHome 'opencode\opencode.jsonc')"
Write-Host "  2. Edit $routesTarget so the right side points at your model"
Write-Host "  3. OpenCode reloads plugins automatically, no restart needed"
Write-Host "  4. Log: $(Join-Path $(if ($env:XDG_STATE_HOME) { $env:XDG_STATE_HOME } else { Join-Path $env:USERPROFILE '.local\state' }) 'opencode\free-limit-fallback.log')"
