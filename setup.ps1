#Requires -Version 5.1
<#
.SYNOPSIS
  Interactive setup for an OpenAI-compatible provider in OpenCode, with an
  optional automatic fallback from a free model to a paid one.

.DESCRIPTION
  The script asks for an API key, finds the provider's models, verifies the key
  with a real request, writes the provider into the user's global opencode.jsonc,
  stores the key in a separate file with restricted permissions, and then offers
  to configure and test the fallback plugin: free -> paid on a quota error and
  paid -> free again after the daily free quota resets.

  The API key is never written to the OpenCode config and never printed.

.EXAMPLE
  .\setup.ps1

.EXAMPLE
  .\setup.ps1 -ProviderId aitunnel -BaseUrl https://api.aitunnel.ru/v1 -Model deepseek-v4.1-flash

.NOTES
  Automation flags (-ApiKey, -Yes, -FallbackFrom, ...) are optional and mostly
  useful for unattended installs. Interactive use needs no parameters.
#>
[CmdletBinding()]
param(
    [string]$ProviderId,
    [string]$ProviderName,
    [string]$BaseUrl,
    [string[]]$Model,
    [string]$ApiKey,
    [string]$FallbackFrom,
    [string]$FallbackTo,
    [switch]$Yes,
    [switch]$SkipFallback,
    [switch]$SkipFallbackTest,
    [switch]$NoSwitchBack,
    [switch]$Standalone,
    [string]$ConfigHome,
    [string]$StateHome
)

$ErrorActionPreference = "Stop"

if ($PSVersionTable.PSVersion.Major -lt 6) {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
}

$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:AssumeYes = $Yes.IsPresent
$script:SecretParam = $ApiKey
$script:SecretEnv = $env:OPENCODE_SETUP_API_KEY
$script:Secret = ""
$script:OpenCodePrefix = @()
if ($Standalone) { $script:OpenCodePrefix = @("--standalone") }

$script:HomeDir = $HOME
if ([string]::IsNullOrWhiteSpace($script:HomeDir)) { $script:HomeDir = $env:USERPROFILE }
if ([string]::IsNullOrWhiteSpace($script:HomeDir)) { $script:HomeDir = $env:HOME }
if ([string]::IsNullOrWhiteSpace($script:HomeDir)) {
    $script:HomeDir = [Environment]::GetFolderPath("UserProfile")
}
if ([string]::IsNullOrWhiteSpace($script:HomeDir)) {
    Write-Host "   X   Не удалось определить домашний каталог пользователя." -ForegroundColor Red
    exit 1
}

# ---------- output ----------

function Step([string]$text) {
    Write-Host ""
    Write-Host "== $text" -ForegroundColor Cyan
}

function Ok([string]$text) { Write-Host "   OK  $text" -ForegroundColor Green }
function Warn([string]$text) { Write-Host "   !   $text" -ForegroundColor Yellow }
function Fail([string]$text) { Write-Host "   X   $text" -ForegroundColor Red }
function Info([string]$text) { Write-Host "       $text" }

function Redact([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return $text }
    if (-not [string]::IsNullOrEmpty($script:Secret)) {
        return $text.Replace($script:Secret, "***")
    }
    return $text
}

function Get-TailText([string]$text, [int]$lines = 15) {
    if ([string]::IsNullOrWhiteSpace($text)) { return "" }
    return (((($text.Trim() -split "\r?\n") | Select-Object -Last $lines)) -join "`n")
}

# ---------- input ----------

function Read-Text([string]$prompt, [string]$default) {
    if ($script:AssumeYes) {
        if (-not [string]::IsNullOrWhiteSpace($default)) { return $default }
        Fail "В режиме -Yes нужно заранее указать значение: $prompt"
        exit 1
    }
    $suffix = ""
    if ($default) { $suffix = " [$default]" }
    while ($true) {
        $value = Read-Host "$prompt$suffix"
        if ([string]::IsNullOrWhiteSpace($value)) { $value = $default }
        if (-not [string]::IsNullOrWhiteSpace($value)) { return $value.Trim() }
        Write-Host "   Введите значение." -ForegroundColor Yellow
    }
}

function Read-YesNo([string]$prompt, [bool]$defaultYes = $true) {
    if ($script:AssumeYes) { return $defaultYes }
    if ($defaultYes) { $hint = "[Y/n]" } else { $hint = "[y/N]" }
    while ($true) {
        $value = Read-Host "$prompt $hint"
        if ([string]::IsNullOrWhiteSpace($value)) { return $defaultYes }
        switch ($value.Trim().ToLower()) {
            "y" { return $true }
            "yes" { return $true }
            "д" { return $true }
            "да" { return $true }
            "n" { return $false }
            "no" { return $false }
            "н" { return $false }
            "нет" { return $false }
            default { Write-Host "   Ответьте y или n." -ForegroundColor Yellow }
        }
    }
}

function Read-Number([string]$prompt, [int]$min, [int]$max, [int]$default) {
    if ($script:AssumeYes) { return $default }
    while ($true) {
        $raw = Read-Host "$prompt (1-$max) [$default]"
        if ([string]::IsNullOrWhiteSpace($raw)) { return $default }
        $n = 0
        if ([int]::TryParse($raw.Trim(), [ref]$n) -and $n -ge $min -and $n -le $max) { return $n }
        Write-Host "   Введите число от $min до $max." -ForegroundColor Yellow
    }
}

function Read-Indexes([string]$prompt, [int]$count, [int]$default) {
    if ($script:AssumeYes) { return @($default) }
    while ($true) {
        $raw = Read-Host "$prompt (например 1 или 1,3) [$default]"
        if ([string]::IsNullOrWhiteSpace($raw)) { return @($default) }
        $parts = $raw -split "[,\s]+" | Where-Object { $_ -ne "" }
        $valid = $true
        $result = @()
        foreach ($part in $parts) {
            $n = 0
            if (-not [int]::TryParse($part, [ref]$n) -or $n -lt 1 -or $n -gt $count) {
                $valid = $false
                break
            }
            $result += $n
        }
        if ($valid -and $result.Count -gt 0) { return ($result | Sort-Object -Unique) }
        Write-Host "   Введите номера от 1 до $count через запятую." -ForegroundColor Yellow
    }
}

function Read-Secret([string]$prompt) {
    if (-not [string]::IsNullOrEmpty($script:SecretParam)) { return $script:SecretParam.Trim() }
    if (-not [string]::IsNullOrEmpty($script:SecretEnv)) { return $script:SecretEnv.Trim() }
    if ($script:AssumeYes) {
        Fail "В режиме -Yes нужен ключ: -ApiKey или OPENCODE_SETUP_API_KEY."
        exit 1
    }

    while ($true) {
        $secure = Read-Host $prompt -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

        if ([string]::IsNullOrWhiteSpace($plain)) {
            Write-Host "   Ключ не может быть пустым." -ForegroundColor Yellow
            continue
        }
        if ($plain -match "\s") {
            Write-Host "   В ключе не должно быть пробелов." -ForegroundColor Yellow
            continue
        }

        if ($script:AssumeYes) { return $plain.Trim() }

        $again = Read-Host "Повторите ключ для проверки" -AsSecureString
        $bstr2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($again)
        try { $plain2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2) }

        if ($plain -ceq $plain2) { return $plain.Trim() }
        Write-Host "   Ключи не совпали, попробуйте снова." -ForegroundColor Yellow
    }
}

# ---------- JSON / JSONC ----------

function Remove-JsonComments([string]$text) {
    $sb = New-Object System.Text.StringBuilder
    $inString = $false
    $escaped = $false
    $i = 0
    while ($i -lt $text.Length) {
        $c = $text[$i]
        if ($inString) {
            [void]$sb.Append($c)
            if ($escaped) { $escaped = $false }
            elseif ($c -eq [char]"\") { $escaped = $true }
            elseif ($c -eq [char]'"') { $inString = $false }
            $i++
            continue
        }
        if ($c -eq [char]'"') {
            $inString = $true
            [void]$sb.Append($c)
            $i++
            continue
        }
        if ($c -eq [char]"/" -and $i + 1 -lt $text.Length) {
            $next = $text[$i + 1]
            if ($next -eq [char]"/") {
                $i += 2
                while ($i -lt $text.Length -and $text[$i] -ne [char]"`n" -and $text[$i] -ne [char]"`r") { $i++ }
                continue
            }
            if ($next -eq [char]"*") {
                $i += 2
                while ($i + 1 -lt $text.Length -and -not ($text[$i] -eq [char]"*" -and $text[$i + 1] -eq [char]"/")) { $i++ }
                $i += 2
                continue
            }
        }
        if ($c -eq [char]",") {
            $j = $i + 1
            while ($j -lt $text.Length -and [char]::IsWhiteSpace($text[$j])) { $j++ }
            if ($j -lt $text.Length -and ($text[$j] -eq [char]"}" -or $text[$j] -eq [char]"]")) {
                $i++
                continue
            }
        }
        [void]$sb.Append($c)
        $i++
    }
    return $sb.ToString()
}

function ConvertTo-OrderedMap($value) {
    if ($null -eq $value) { return $null }

    if ($value -is [System.Collections.IDictionary]) {
        $map = [ordered]@{}
        foreach ($key in $value.Keys) { $map[$key] = ConvertTo-OrderedMap $value[$key] }
        return $map
    }

    if ($value -is [System.Management.Automation.PSCustomObject]) {
        $map = [ordered]@{}
        foreach ($property in $value.PSObject.Properties) {
            $map[$property.Name] = ConvertTo-OrderedMap $property.Value
        }
        return $map
    }

    if ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) {
        $items = @()
        foreach ($item in $value) { $items += , (ConvertTo-OrderedMap $item) }
        return , $items
    }

    return $value
}

function Read-JsonFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return [ordered]@{} }
    $text = [System.IO.File]::ReadAllText($path)
    if ([string]::IsNullOrWhiteSpace($text)) { return [ordered]@{} }
    $clean = Remove-JsonComments $text
    if ([string]::IsNullOrWhiteSpace($clean)) { return [ordered]@{} }
    $parsed = $clean | ConvertFrom-Json
    return ConvertTo-OrderedMap $parsed
}

function Write-JsonFile([string]$path, $data) {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $json = $data | ConvertTo-Json -Depth 100 -EscapeHandling Default
    }
    else {
        $json = $data | ConvertTo-Json -Depth 100
    }
    $directory = Split-Path -Parent $path
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    $temp = "$path.tmp-$PID"
    [System.IO.File]::WriteAllText($temp, $json + "`n", $script:Utf8NoBom)
    Move-Item -LiteralPath $temp -Destination $path -Force
}

function Backup-File([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backup = "$path.bak-$stamp"
    Copy-Item -LiteralPath $path -Destination $backup -Force
    return $backup
}

# ---------- provider helpers ----------

function Normalize-BaseUrl([string]$url) {
    $value = $url.Trim().TrimEnd("/")
    $value = $value -replace "/(chat/completions|models)$", ""
    if ($value -notmatch "^https?://") {
        throw "Адрес API должен начинаться с https:// (например https://api.example.com/v1)."
    }
    if ($value -notmatch "^https://") {
        if ($value -notmatch "^http://(127\.0\.0\.1|localhost)(:\d+)?") {
            throw "Небезопасный адрес: используйте https:// (http разрешён только для localhost)."
        }
    }
    return $value
}

function Get-ProviderIdFromUrl([string]$url) {
    $hostName = ([Uri]$url).Host
    $hostName = $hostName -replace "^api\.", ""
    $guess = ($hostName -split "\.")[0]
    $guess = $guess.ToLowerInvariant() -replace "[^a-z0-9]+", "-"
    $guess = $guess.Trim("-")
    if ([string]::IsNullOrWhiteSpace($guess) -or $guess -match "^\d+$" -or $guess -eq "localhost") {
        return "provider"
    }
    return $guess
}

function Get-ModelIds($response) {
    $items = $null
    if ($null -eq $response) { return @() }
    if ($response -is [System.Array]) { $items = $response }
    elseif ($response.PSObject.Properties.Name -contains "data") { $items = $response.data }
    elseif ($response.PSObject.Properties.Name -contains "models") { $items = $response.models }

    $ids = @()
    foreach ($item in @($items)) {
        if ($null -eq $item) { continue }
        if ($item -is [string]) { $ids += $item }
        elseif ($item.PSObject.Properties.Name -contains "id") { $ids += [string]$item.id }
    }
    return @($ids | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
}

function Get-HttpStatus($error) {
    try { return [int]$error.Exception.Response.StatusCode } catch { return 0 }
}

function Get-HttpErrorText($error) {
    $message = ""
    try {
        if ($error.ErrorDetails -and $error.ErrorDetails.Message) {
            $message = $error.ErrorDetails.Message
        }
        elseif ($error.Exception.Response) {
            $response = $error.Exception.Response
            if ($response.PSObject.Methods.Name -contains "GetResponseStream") {
                # Windows PowerShell 5.1 / .NET Framework
                $stream = $response.GetResponseStream()
                $reader = New-Object System.IO.StreamReader($stream)
                $message = $reader.ReadToEnd()
                $reader.Dispose()
            }
            elseif ($response.Content) {
                # PowerShell 6+ / .NET
                $message = $response.Content.ReadAsStringAsync().Result
            }
        }
        else {
            $message = $error.Exception.Message
        }
    }
    catch {
        $message = $error.Exception.Message
    }
    if ([string]::IsNullOrWhiteSpace($message)) { $message = $error.Exception.Message }
    $message = $message -replace "\s+", " "
    if ($message.Length -gt 400) { $message = $message.Substring(0, 400) + "..." }
    return (Redact $message)
}

function Set-KeyFileAcl([string]$path) {
    if ($env:OS -ne "Windows_NT") {
        try { & chmod 600 $path } catch { }
        return
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $path /inheritance:r /grant:r ("{0}:F" -f $identity) | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Warn "Не удалось ограничить права на файл ключа. Проверьте вручную: $path"
    }
}

# ---------- OpenCode helpers ----------

function Invoke-OpenCode([string[]]$arguments) {
    $all = @($script:OpenCodePrefix) + @($arguments)
    return (& opencode @all 2>&1)
}

function Get-CatalogModels() {
    $output = Invoke-OpenCode @("models")
    $result = @()
    foreach ($line in $output) {
        $value = ([string]$line).Trim() -replace "\x1b\[[0-9;]*m", ""
        if ($value -match "^[^/\s]+/[^\s]+$") { $result += $value }
    }
    return @($result | Sort-Object -Unique)
}

function Test-CatalogModel([string]$catalogModel) {
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $models = Get-CatalogModels
        if ($models -contains $catalogModel) { return $true }
        if ($attempt -lt 3) {
            try { Invoke-OpenCode @("reload") | Out-Null } catch { }
            Start-Sleep -Seconds 2
        }
    }
    return $false
}

# ---------- fallback test ----------

function Get-FreePort() {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()
    return $port
}

function Start-Stub429([int]$port) {
    $job = Start-Job -ArgumentList $port -ScriptBlock {
        param($Port)
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        try {
            while ($true) {
                $client = $listener.AcceptTcpClient()
                try {
                    $stream = $client.GetStream()
                    $buffer = New-Object byte[] 4096
                    $header = ""
                    while ($header -notmatch "`r`n`r`n") {
                        $read = $stream.Read($buffer, 0, $buffer.Length)
                        if ($read -le 0) { break }
                        $header += [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
                    }

                    $match = [regex]::Match($header, "(?im)^content-length:\s*(\d+)")
                    if ($match.Success) {
                        $expected = [int]$match.Groups[1].Value
                        $split = $header.IndexOf("`r`n`r`n")
                        $have = 0
                        if ($split -ge 0) {
                            $have = [System.Text.Encoding]::ASCII.GetByteCount($header.Substring($split + 4))
                        }
                        $remaining = $expected - $have
                        while ($remaining -gt 0) {
                            $read = $stream.Read($buffer, 0, [Math]::Min($remaining, $buffer.Length))
                            if ($read -le 0) { break }
                            $remaining -= $read
                        }
                    }

                    $body = '{"error":{"message":"Daily free limit reached.","type":"rate_limit_error"}}'
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
                    $head = "HTTP/1.1 429 Too Many Requests`r`nContent-Type: application/json`r`nContent-Length: $($bytes.Length)`r`nConnection: close`r`n`r`n"
                    $headBytes = [System.Text.Encoding]::ASCII.GetBytes($head)
                    $stream.Write($headBytes, 0, $headBytes.Length)
                    $stream.Write($bytes, 0, $bytes.Length)
                    $stream.Flush()
                }
                catch { }
                finally { $client.Close() }
            }
        }
        finally { $listener.Stop() }
    }
    return $job
}

function Test-StubReady([int]$port, [int]$timeoutSeconds = 10) {
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $client.Connect("127.0.0.1", $port)
            return $true
        }
        catch {
            Start-Sleep -Milliseconds 200
        }
        finally {
            $client.Close()
        }
    }
    return $false
}

# =====================================================================
# main
# =====================================================================

Write-Host ""
Write-Host "OpenCode: настройка платного провайдера и автоперехода" -ForegroundColor White
Write-Host "------------------------------------------------------" -ForegroundColor DarkGray

# --- preflight ---

Step "Проверка окружения"

$opencodeCommand = Get-Command opencode -ErrorAction SilentlyContinue
if (-not $opencodeCommand) {
    Fail "OpenCode не найден в PATH."
    Info "Установите его (https://opencode.ai/docs/) и запустите скрипт снова."
    exit 1
}
$opencodeExe = $opencodeCommand.Source
if ([string]::IsNullOrEmpty($opencodeExe)) { $opencodeExe = "opencode" }

$versionText = ""
try { $versionText = (& opencode --version 2>&1 | Out-String).Trim() } catch { }
$versionMatch = [regex]::Match($versionText, "(\d+)\.(\d+)")
if ($versionMatch.Success -and [int]$versionMatch.Groups[1].Value -lt 2) {
    Fail "Найдена старая версия OpenCode ($versionText). Нужна 2.x."
    exit 1
}
Ok "OpenCode найден: $versionText"

if ($env:OS -eq "Windows_NT") {
    $windowsBuild = [Environment]::OSVersion.Version.Build
    if ($windowsBuild -lt 10240) {
        Fail "Нужна Windows 10 или новее (обнаружена сборка $windowsBuild)."
        exit 1
    }
    Ok "Windows: сборка $windowsBuild"
}

if (-not $ConfigHome) {
    if ($env:XDG_CONFIG_HOME) { $ConfigHome = $env:XDG_CONFIG_HOME }
    else { $ConfigHome = Join-Path $script:HomeDir ".config" }
}
if (-not $StateHome) {
    if ($env:XDG_STATE_HOME) { $StateHome = $env:XDG_STATE_HOME }
    else { $StateHome = Join-Path $script:HomeDir ".local\state" }
}

$configDir = Join-Path $ConfigHome "opencode"
$pluginsDir = Join-Path $configDir "plugins"
$logPath = Join-Path (Join-Path $StateHome "opencode") "free-limit-fallback.log"

$configPath = $null
foreach ($name in @("opencode.jsonc", "opencode.json")) {
    $candidate = Join-Path $configDir $name
    if (Test-Path -LiteralPath $candidate) { $configPath = $candidate; break }
}
if (-not $configPath) { $configPath = Join-Path $configDir "opencode.jsonc" }

if (-not (Test-Path -LiteralPath $configDir)) {
    New-Item -ItemType Directory -Force -Path $configDir | Out-Null
}
Ok "Каталог конфигурации: $configDir"

# --- provider ---

Step "Провайдер"

$presets = @(
    [pscustomobject]@{ Title = "AITunnel"; Url = "https://api.aitunnel.ru/v1"; Name = "AITunnel" },
    [pscustomobject]@{ Title = "OpenRouter"; Url = "https://openrouter.ai/api/v1"; Name = "OpenRouter" },
    [pscustomobject]@{ Title = "DeepSeek"; Url = "https://api.deepseek.com/v1"; Name = "DeepSeek" },
    [pscustomobject]@{ Title = "OpenAI"; Url = "https://api.openai.com/v1"; Name = "OpenAI" },
    [pscustomobject]@{ Title = "Другой OpenAI-совместимый провайдер"; Url = $null; Name = $null }
)

if (-not $BaseUrl) {
    for ($i = 0; $i -lt $presets.Count; $i++) {
        Info ("{0}) {1}" -f ($i + 1), $presets[$i].Title)
    }
    $choice = Read-Number "Выберите провайдера" 1 $presets.Count 1
    $preset = $presets[$choice - 1]
    if ($preset.Url) {
        $BaseUrl = $preset.Url
        if (-not $ProviderName) { $ProviderName = $preset.Name }
        Ok "Адрес API: $BaseUrl"
    }
    else {
        $BaseUrl = Read-Text "Введите базовый адрес API (обычно заканчивается на /v1)" $null
    }
}

$BaseUrl = Normalize-BaseUrl $BaseUrl

if (-not $ProviderId) {
    $ProviderId = Get-ProviderIdFromUrl $BaseUrl
    $custom = Read-Text "Короткое имя провайдера в конфиге" $ProviderId
    $ProviderId = $custom
}
$ProviderId = ($ProviderId.ToLowerInvariant() -replace "[^a-z0-9-]+", "-").Trim("-")
if ([string]::IsNullOrWhiteSpace($ProviderId)) { $ProviderId = "provider" }
if (-not $ProviderName) { $ProviderName = ([Uri]$BaseUrl).Host }
Ok "Провайдер: $ProviderId ($ProviderName)"

# --- key ---

Step "API-ключ"
Info "Ключ сохраняется в отдельный файл с ограниченными правами и не попадает в opencode.jsonc."
Info "Ввод не отображается на экране."

$secret = Read-Secret "Вставьте API-ключ"
if ([string]::IsNullOrWhiteSpace($secret)) {
    Fail "Ключ не получен."
    exit 1
}
$script:Secret = $secret
Ok "Ключ получен (длина: $($secret.Length) символов)"

# --- models ---

Step "Модели провайдера"

$availableModels = @()
try {
    $response = Invoke-RestMethod -Uri "$BaseUrl/models" -Method Get `
        -Headers @{ Authorization = "Bearer $secret" } -TimeoutSec 40 -ErrorAction Stop
    $availableModels = @(Get-ModelIds $response)
}
catch {
    $status = Get-HttpStatus $_
    $message = Get-HttpErrorText $_
    if ($status -eq 401 -or $status -eq 403) {
        Fail "Провайдер отклонил ключ (HTTP $status). Проверьте ключ и попробуйте снова."
        exit 1
    }
    Warn "Не удалось получить список моделей: $message"
}

if ($Model) {
    $selectedModels = @($Model)
    Ok ("Модели из параметров: " + ($selectedModels -join ", "))
}
elseif ($availableModels.Count -eq 0) {
    Warn "Список моделей получить не удалось, введите id вручную (смотрите документацию провайдера)."
    $manualModel = Read-Text "id модели" $null
    $selectedModels = @($manualModel)
}
else {
    Info "Доступные модели:"
    for ($i = 0; $i -lt $availableModels.Count; $i++) {
        Info ("  {0,2}) {1}" -f ($i + 1), $availableModels[$i])
    }
    $indexes = Read-Indexes "Выберите модель (можно несколько, через запятую)" $availableModels.Count 1
    $selectedModels = @()
    foreach ($index in $indexes) { $selectedModels += $availableModels[$index - 1] }
    Ok ("Выбрано: " + ($selectedModels -join ", "))
}

# --- live test ---

$selectedModels = @($selectedModels | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -ne "" } | Sort-Object -Unique)
if ($selectedModels.Count -eq 0) {
    Fail "Не выбрана ни одна модель."
    exit 1
}

Step "Проверка ключа и модели"

$testModel = $selectedModels[0]
$testBody = [ordered]@{
    model    = $testModel
    messages = @(@{ role = "user"; content = "Reply with exactly: OK" })
    stream   = $false
} | ConvertTo-Json -Depth 10

try {
    $testResponse = Invoke-RestMethod -Uri "$BaseUrl/chat/completions" -Method Post `
        -Headers @{ Authorization = "Bearer $secret" } -ContentType "application/json" `
        -Body $testBody -TimeoutSec 60 -ErrorAction Stop
}
catch {
    $status = Get-HttpStatus $_
    $message = Get-HttpErrorText $_
    Fail "Запрос к модели не прошёл (HTTP $status): $message"
    Info "Конфигурация не изменена."
    exit 1
}

$answer = ""
$reasoning = ""
$finish = ""
try {
    $answer = [string]$testResponse.choices[0].message.content
    $reasoning = [string]$testResponse.choices[0].message.reasoning_content
    $finish = [string]$testResponse.choices[0].finish_reason
} catch { }

if ([string]::IsNullOrWhiteSpace($answer)) {
    if (-not [string]::IsNullOrWhiteSpace($reasoning) -or -not [string]::IsNullOrWhiteSpace($finish)) {
        Ok "Модель ответила (без текста, finish_reason='$finish')."
    }
    else {
        Fail "Провайдер ответил, но текст ответа пустой. Проверьте модель вручную."
        Info "Конфигурация не изменена."
        exit 1
    }
}
else {
    Ok "Модель ответила: $($answer.Trim())"
}

# --- write config ---

Step "Запись конфигурации"

try {
    $config = Read-JsonFile $configPath
}
catch {
    Fail "Не удалось разобрать $configPath : $($_.Exception.Message)"
    Info "Исправьте файл вручную или восстановите его из резервной копии."
    exit 1
}

if (-not $config.Contains("`$schema")) {
    $config["`$schema"] = "https://opencode.ai/config.json"
}
if (-not $config.Contains("providers")) {
    $config["providers"] = [ordered]@{}
}
$providers = $config["providers"]
$providerExisted = $providers.Contains($ProviderId)
if ($providerExisted -and -not $script:AssumeYes) {
    Warn "Провайдер $ProviderId уже есть в конфиге."
    if (-not (Read-YesNo "Обновить его настройки?" $true)) {
        Info "Конфигурация не изменена."
        exit 0
    }
}
if (-not $providers.Contains($ProviderId)) {
    $providers[$ProviderId] = [ordered]@{}
}
$provider = $providers[$ProviderId]
$provider["name"] = $ProviderName
$provider["package"] = "@opencode/ai/providers/openai-compatible"

if (-not $provider.Contains("settings")) { $provider["settings"] = [ordered]@{} }
$settings = $provider["settings"]

$secretsDir = Join-Path $script:HomeDir ".secrets"
if (-not (Test-Path -LiteralPath $secretsDir)) {
    New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null
}
if ($env:OS -ne "Windows_NT") {
    try { & chmod 700 $secretsDir } catch { }
}
$keyPath = Join-Path $secretsDir "$ProviderId.key"
if (-not (Test-Path -LiteralPath $keyPath)) {
    New-Item -ItemType File -Path $keyPath -Force | Out-Null
}
# Restrict access before the secret is written, so the key is never stored
# under inherited permissions even for a short window.
Set-KeyFileAcl $keyPath
[System.IO.File]::WriteAllText($keyPath, $secret, $script:Utf8NoBom)
Set-KeyFileAcl $keyPath
Ok "Ключ сохранён: $keyPath"

$settings["baseURL"] = $BaseUrl
$settings["apiKey"] = "{file:~/.secrets/$ProviderId.key}"

if (-not $provider.Contains("models")) { $provider["models"] = [ordered]@{} }
$providerModels = $provider["models"]
foreach ($modelId in $selectedModels) {
    if (-not $providerModels.Contains($modelId)) {
        $providerModels[$modelId] = [ordered]@{
            name         = $modelId
            capabilities = [ordered]@{
                tools  = $true
                input  = @("text")
                output = @("text")
            }
        }
    }
}

$configBackup = Backup-File $configPath
Write-JsonFile $configPath $config
if ($configBackup) { Ok "Резервная копия конфига: $configBackup" }
Ok "Провайдер добавлен в $configPath"

# --- verify in OpenCode ---

Step "Проверка в OpenCode"

$catalogModel = "$ProviderId/$testModel"
$visible = Test-CatalogModel $catalogModel

if (-not $visible) {
    Fail "OpenCode пока не видит модель $catalogModel."
    Info "Проверьте файл $configPath и логи OpenCode."
    if (-not $script:AssumeYes) {
        if (Read-YesNo "Вернуть конфиг из резервной копии?" $true) {
            if ($configBackup) { Copy-Item -LiteralPath $configBackup -Destination $configPath -Force }
            Ok "Конфиг восстановлен."
        }
    }
    exit 1
}
Ok "OpenCode видит модель $catalogModel"

# --- fallback ---

$fallbackConfigured = $false
$fallbackTestFailed = $false
$enableSwitchBack = $false
$routesPath = Join-Path $pluginsDir "free-limit-fallback.routes.json"

if (-not $SkipFallback) {
    Step "Автопереход на платную модель"

    $enableFallback = $false
    if ($FallbackFrom -and $FallbackTo) {
        $enableFallback = $true
    }
    else {
        Info "При исчерпании лимита бесплатной модели сессия сможет продолжить работу на платной, а на следующий день вернётся на бесплатную."
        $enableFallback = Read-YesNo "Настроить автопереход?" $true
    }

    if ($enableFallback) {
        $catalog = @(Get-CatalogModels)
        $freeModels = @($catalog | Where-Object { $_ -match "^opencode/.+-free$" })
        if ($freeModels.Count -eq 0) {
            $freeModels = @($catalog | Where-Object { $_ -like "opencode/*" })
        }

        if ($FallbackFrom) {
            $sourceModel = $FallbackFrom
        }
        elseif ($freeModels.Count -gt 0) {
            $defaultModel = ""
            if ($config.Contains("model") -and $config["model"] -is [string]) { $defaultModel = $config["model"] }
            $defaultIndex = 1
            for ($i = 0; $i -lt $freeModels.Count; $i++) {
                if ($freeModels[$i] -eq $defaultModel) { $defaultIndex = $i + 1 }
            }
            Info "Бесплатные модели OpenCode:"
            for ($i = 0; $i -lt $freeModels.Count; $i++) {
                $mark = ""
                if ($freeModels[$i] -eq $defaultModel) { $mark = "  <- сейчас по умолчанию" }
                Info ("  {0,2}) {1}{2}" -f ($i + 1), $freeModels[$i], $mark)
            }
            $sourceIndex = Read-Number "С какой бесплатной модели переключаться" 1 $freeModels.Count $defaultIndex
            $sourceModel = $freeModels[$sourceIndex - 1]
        }
        else {
            Warn "Бесплатные модели OpenCode не найдены (нужен вход в аккаунт OpenCode)."
            $sourceModel = Read-Text "Введите модель, с которой нужен переход (provider/model)" $null
        }

        if ($FallbackTo) {
            $targetModel = $FallbackTo
        }
        elseif ($selectedModels.Count -eq 1) {
            $targetModel = "$ProviderId/$($selectedModels[0])"
        }
        else {
            Info "На какую платную модель переключаться?"
            for ($i = 0; $i -lt $selectedModels.Count; $i++) {
                Info ("  {0,2}) {1}/{2}" -f ($i + 1), $ProviderId, $selectedModels[$i])
            }
            $targetIndex = Read-Number "Выберите модель" 1 $selectedModels.Count 1
            $targetModel = "$ProviderId/$($selectedModels[$targetIndex - 1])"
        }

        foreach ($routeModel in @($sourceModel, $targetModel)) {
            if ($routeModel -notmatch "^[^/\s]+/\S+$") {
                Fail "Некорректное имя модели: $routeModel (нужно provider/model)."
                exit 1
            }
        }
        if ($sourceModel -eq $targetModel) {
            Fail "Бесплатная и платная модели совпадают: $sourceModel."
            exit 1
        }
        if ($catalog -notcontains $targetModel) {
            Warn "Модель $targetModel не видна в списке OpenCode — проверка автоперехода покажет, доступна ли она."
        }

        Ok "Маршрут: $sourceModel -> $targetModel"

        Info "После сброса суточного лимита (в местную полночь) сессия вернётся на бесплатную модель при первом новом запросе."
        $enableSwitchBack = Read-YesNo "Включить автоматический возврат на бесплатную модель?" (-not $NoSwitchBack.IsPresent)
        if ($enableSwitchBack) { Ok "Автовозврат включён." } else { Info "Автовозврат отключён: сессия останется на платной модели." }

        if (-not (Test-Path -LiteralPath $pluginsDir)) {
            New-Item -ItemType Directory -Force -Path $pluginsDir | Out-Null
        }

        $pluginSource = Join-Path $PSScriptRoot "free-limit-fallback.ts"
        if (-not (Test-Path -LiteralPath $pluginSource)) {
            Fail "Рядом со скриптом нет free-limit-fallback.ts — плагин не установлен."
            exit 1
        }
        $pluginTarget = Join-Path $pluginsDir "free-limit-fallback.ts"
        if (Test-Path -LiteralPath $pluginTarget) {
            $sourceHash = (Get-FileHash -LiteralPath $pluginSource).Hash
            $targetHash = (Get-FileHash -LiteralPath $pluginTarget).Hash
            if ($sourceHash -ne $targetHash) {
                $pluginBackup = "$pluginTarget.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
                Copy-Item -LiteralPath $pluginTarget -Destination $pluginBackup -Force
                Copy-Item -LiteralPath $pluginSource -Destination $pluginTarget -Force
                Ok "Плагин обновлён (старая версия: $pluginBackup)"
            }
            else {
                Ok "Плагин уже установлен."
            }
        }
        else {
            Copy-Item -LiteralPath $pluginSource -Destination $pluginTarget -Force
            Ok "Плагин установлен: $pluginTarget"
        }

        $routes = [ordered]@{ routes = [ordered]@{} }
        if (Test-Path -LiteralPath $routesPath) {
            try {
                $existing = Read-JsonFile $routesPath
                if ($existing.Contains("routes") -and $existing["routes"] -is [System.Collections.IDictionary]) {
                    foreach ($key in $existing["routes"].Keys) {
                        $routes["routes"][$key] = $existing["routes"][$key]
                    }
                }
            }
            catch {
                $routesBackup = Backup-File $routesPath
                Warn "Файл маршрутов повреждён, создаю заново (копия: $routesBackup)."
            }
        }
        $routes["routes"][$sourceModel] = $targetModel
        $routes["switchBack"] = [bool]$enableSwitchBack
        $routesBackupNew = Backup-File $routesPath
        Write-JsonFile $routesPath $routes
        if ($routesBackupNew) { Ok "Прежние маршруты сохранены: $routesBackupNew" }
        Ok "Маршруты записаны: $routesPath"
        $fallbackConfigured = $true

        # --- fallback test ---

        if (-not $SkipFallbackTest) {
            Step "Проверка автоперехода"
            Info "Будет отправлен один короткий запрос на платную модель (стоимость — доли цента)."
            $runTest = Read-YesNo "Выполнить проверку?" $true

            if ($runTest) {
                $originalRoutes = $null
                if (Test-Path -LiteralPath $routesPath) {
                    $originalRoutes = [System.IO.File]::ReadAllText($routesPath)
                }
                $stubJob = $null
                $job = $null
                $tempProject = $null
                try {
                    $port = Get-FreePort
                    $stubJob = Start-Stub429 $port
                    if (-not (Test-StubReady $port 10)) {
                        throw "локальный тестовый сервер не запустился"
                    }

                    $stubRoutes = Read-JsonFile $routesPath
                    $stubRoutes["routes"]["stub429/broken"] = $targetModel
                    Write-JsonFile $routesPath $stubRoutes

                    $tempProject = Join-Path ([System.IO.Path]::GetTempPath()) ("opencode-fallback-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
                    New-Item -ItemType Directory -Force -Path $tempProject | Out-Null
                    # Isolate data/state/cache so the check does not leave a test
                    # session in the real database or a record in the real state.
                    $testData = Join-Path $tempProject "data"
                    $testState = Join-Path $tempProject "state"
                    $testCache = Join-Path $tempProject "cache"
                    New-Item -ItemType Directory -Force -Path $testData, $testState, $testCache | Out-Null
                    $stubConfig = [ordered]@{
                        "`$schema" = "https://opencode.ai/config.json"
                        "model"    = "stub429/broken"
                        "providers" = [ordered]@{
                            "stub429" = [ordered]@{
                                "package"  = "@opencode/ai/providers/openai-compatible"
                                "settings" = [ordered]@{
                                    "baseURL" = "http://127.0.0.1:$port/v1"
                                    "apiKey"  = "stub"
                                }
                                "models"   = [ordered]@{
                                    "broken" = [ordered]@{
                                        "capabilities" = [ordered]@{
                                            "tools"  = $true
                                            "input"  = @("text")
                                            "output" = @("text")
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Write-JsonFile (Join-Path $tempProject "opencode.json") $stubConfig

                    # Always use a private server for the test: the background
                    # service may cache configuration and would not see the
                    # temporary stub project.
                    $job = Start-Job -ScriptBlock {
                        param($Directory, $Executable, $Model, $Prompt, $DataHome, $StateHome, $CacheHome)
                        Set-Location $Directory
                        $env:XDG_DATA_HOME = $DataHome
                        $env:XDG_STATE_HOME = $StateHome
                        $env:XDG_CACHE_HOME = $CacheHome
                        $env:OPENCODE_DISABLE_AUTOUPDATE = "1"
                        & $Executable --standalone run --model $Model $Prompt 2>&1 | Out-String
                    } -ArgumentList $tempProject, $opencodeExe, "stub429/broken", "Reply with exactly: OK", $testData, $testState, $testCache

                    $finished = Wait-Job $job -Timeout 180
                    if (-not $finished) {
                        Stop-Job $job
                        $output = ""
                    }
                    else {
                        $output = (Receive-Job $job -ErrorAction SilentlyContinue | Out-String)
                    }
                    Remove-Job $job -Force | Out-Null
                    $job = $null
                    $cleanOutput = $output -replace "\x1b\[[0-9;]*m", ""

                    if (-not $finished) {
                        $fallbackTestFailed = $true
                        Fail "Проверка не завершилась за 3 минуты."
                    }
                    elseif ($cleanOutput -match "(?m)^\s*OK\s*$") {
                        Ok "Автопереход работает: тестовый лимит исчерпан, ответ получен с $targetModel."
                    }
                    elseif ($cleanOutput -match "(?i)error:") {
                        $fallbackTestFailed = $true
                        Fail "Автопереход не сработал. Вывод OpenCode:"
                        Info (Redact (Get-TailText $cleanOutput))
                    }
                    else {
                        $fallbackTestFailed = $true
                        Fail "Неожиданный ответ при проверке:"
                        Info (Redact (Get-TailText $cleanOutput))
                    }

                    $testLogPath = Join-Path (Join-Path $testState "opencode") "free-limit-fallback.log"
                    if (Test-Path -LiteralPath $testLogPath) {
                        $logTail = @(Get-Content -LiteralPath $testLogPath -Tail 3)
                        Info "Последние строки лога:"
                        foreach ($line in $logTail) { Info ("  " + (Redact $line)) }
                    }
                }
                catch {
                    $fallbackTestFailed = $true
                    Fail "Проверка автоперехода не удалась: $($_.Exception.Message)"
                }
                finally {
                    if ($job) { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue }
                    if ($stubJob) { Stop-Job $stubJob -ErrorAction SilentlyContinue; Remove-Job $stubJob -Force -ErrorAction SilentlyContinue }
                    if ($originalRoutes -ne $null) {
                        [System.IO.File]::WriteAllText($routesPath, $originalRoutes, $script:Utf8NoBom)
                    }
                    else {
                        # Always leave the user's routes in place, never delete the file.
                        Write-JsonFile $routesPath $routes
                    }
                    if ($tempProject -and (Test-Path -LiteralPath $tempProject)) {
                        Remove-Item -LiteralPath $tempProject -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
            }
            else {
                Info "Проверка пропущена. Её можно выполнить позже, исчерпав лимит бесплатной модели."
            }
        }
    }
    else {
        Info "Автопереход не настраивается."
    }
}

# --- summary ---

Step "Готово"

Ok "Провайдер: $ProviderId ($BaseUrl)"
Ok "Модели: $(($selectedModels | ForEach-Object { "$ProviderId/$_" }) -join ', ')"
Ok "Ключ: $keyPath (права ограничены)"
if ($configBackup) { Info "Резервная копия конфига: $configBackup" }
if ($fallbackConfigured) {
    Ok "Автопереход: $sourceModel -> $targetModel"
    if ($enableSwitchBack) {
        Ok "Автовозврат: на бесплатную модель при первом запросе после смены локальной даты"
    }
    else {
        Info "Автовозврат отключён: сессия останется на платной модели."
    }
    if ($fallbackTestFailed) {
        Warn "Проверка автоперехода не прошла (см. сообщения выше). Настройка записана, но её нужно проверить."
    }
    Info "Маршруты: $routesPath"
    Info "Лог: $logPath"
}
else {
    Info "Автопереход не настроен."
}
Info ""
Info "Дальше:"
Info "  - выберите модель командой /models в OpenCode;"
Info "  - ключ лежит отдельно и не виден в конфиге;"
Info "  - отключить автопереход: удалить $pluginsDir\free-limit-fallback.ts"
Info "    (или убрать маршрут из free-limit-fallback.routes.json);"
Info "  - отключить только автовозврат: поставить `"switchBack`": false в том же файле."
if ($fallbackTestFailed) { exit 1 }
