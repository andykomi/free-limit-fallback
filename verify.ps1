#Requires -Version 5.1
<#
.SYNOPSIS
  Verifies the SHA-256 hashes of the kit files against docs/security/SHA256SUMS.

.DESCRIPTION
  Reads docs/security/SHA256SUMS, recomputes each listed file and reports
  missing, changed or out-of-root entries. Paths are resolved and checked
  against the repository root, so a tampered checksum file cannot make the
  script read or hash an arbitrary file.

.EXAMPLE
  .\verify.ps1
#>
[CmdletBinding()]
param(
    [string]$Root = ""
)

if ([string]::IsNullOrWhiteSpace($Root)) {
    # With [CmdletBinding()] Windows PowerShell 5.1 does not populate
    # $PSScriptRoot inside the param block, so resolve it here.
    $Root = Split-Path -Parent $PSCommandPath
}

$ErrorActionPreference = "Stop"

$sumsPath = Join-Path $Root "docs/security/SHA256SUMS"
if (-not (Test-Path -LiteralPath $sumsPath)) {
    Write-Host "   X   Не найден $sumsPath" -ForegroundColor Red
    exit 2
}

$rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
$checked = 0
$failed = 0
$missing = 0

foreach ($line in [System.IO.File]::ReadAllLines($sumsPath)) {
    if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
    $parts = $line -split "\s{2}", 2
    if ($parts.Count -ne 2) {
        Write-Host "   !   Пропущена строка: $line" -ForegroundColor Yellow
        $failed++
        continue
    }
    $expected = $parts[0].Trim().ToLowerInvariant()
    $relative = $parts[1].Trim()
    if ($relative -match "^[A-Za-z]:" -or $relative.StartsWith("/") -or $relative.StartsWith("\")) {
        Write-Host "   X   Недопустимый путь: $relative" -ForegroundColor Red
        $failed++
        continue
    }
    $full = [System.IO.Path]::GetFullPath((Join-Path $Root $relative))
    if (-not $full.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Host "   X   Путь вне проекта: $relative" -ForegroundColor Red
        $failed++
        continue
    }
    if (-not (Test-Path -LiteralPath $full)) {
        Write-Host "   X   Файл отсутствует: $relative" -ForegroundColor Red
        $missing++
        continue
    }
    $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Write-Host "   X   Не совпадает хэш: $relative" -ForegroundColor Red
        $failed++
        continue
    }
    $checked++
}

Write-Host ""
if ($failed -eq 0 -and $missing -eq 0) {
    Write-Host "   OK  Проверено файлов: $checked. Все хэши совпадают." -ForegroundColor Green
    exit 0
}
Write-Host "   X   Не прошли проверку: $failed, отсутствуют: $missing (проверено: $checked)." -ForegroundColor Red
exit 1
