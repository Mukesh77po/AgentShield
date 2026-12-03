# demo.ps1 - start AgentShield and a public tunnel with one command.
#
#   .\demo.ps1              # local server + public trycloudflare URL
#   .\demo.ps1 -LocalOnly   # just the local server (fastest, 127.0.0.1:8000)
#
# Safe to re-run: it stops a previous instance on the same port first.

param(
    [int]$Port = 8000,
    [switch]$LocalOnly
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$logDir = Join-Path $env:TEMP "opencode"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$serverLog = Join-Path $logDir "agentshield_server.log"
$tunnelLog = Join-Path $logDir "agentshield_tunnel.log"

function Wait-Health {
    param([string]$Url, [int]$Seconds = 40)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -Uri "$Url/api/health" -TimeoutSec 3 -UseBasicParsing
            if ($r.StatusCode -eq 200) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 400
    }
    return $false
}

# 1. Free the port and drop an old tunnel.
$owners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique
foreach ($procId in $owners) {
    Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
}
Get-Process -Name cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1

# 2. Start the API + built frontend.
$env:RELOAD = "0"
$env:PORT = "$Port"
Start-Process -FilePath (Join-Path $root ".venv\Scripts\python.exe") `
    -ArgumentList "serve.py" -WorkingDirectory $root -WindowStyle Hidden `
    -RedirectStandardOutput $serverLog -RedirectStandardError "$serverLog.err"

$local = "http://127.0.0.1:$Port"
if (-not (Wait-Health $local)) {
    Write-Host "Server did not come up. Last lines of $serverLog.err:" -ForegroundColor Red
    Get-Content "$serverLog.err" -Tail 20 -ErrorAction SilentlyContinue
    exit 1
}
Write-Host "Local   $local" -ForegroundColor Green

if ($LocalOnly) {
    Write-Host "Done. Local only - no tunnel started." -ForegroundColor Green
    exit 0
}

# 3. Start the public tunnel. http2 is used because QUIC keeps failing on
#    networks that drop outbound UDP.
$cf = Join-Path $env:LOCALAPPDATA "Temp\opencode\cloudflared.exe"
if (-not (Test-Path $cf)) {
    Write-Host "cloudflared not found at $cf" -ForegroundColor Red
    exit 1
}
Remove-Item $tunnelLog -ErrorAction SilentlyContinue
Start-Process -FilePath $cf `
    -ArgumentList "tunnel", "--url", $local, "--protocol", "http2", "--edge-ip-version", "4", `
                  "--no-autoupdate", "--logfile", $tunnelLog, "--loglevel", "info" -WindowStyle Hidden

$public = $null
$deadline = (Get-Date).AddSeconds(30)
while (-not $public -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
    if (Test-Path $tunnelLog) {
        $m = Select-String -Path $tunnelLog -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($m) { $public = $m.Matches[0].Value }
    }
}
if (-not $public) {
    Write-Host "Tunnel did not report a URL. See $tunnelLog" -ForegroundColor Red
    exit 1
}
Write-Host "Public  $public" -ForegroundColor Green

# The hostname is assigned before the edge connection is up; wait for the
# registered line instead of hammering the URL (that used to add a minute).
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    if (Select-String -Path $tunnelLog -Pattern "Registered tunnel connection" -Quiet -ErrorAction SilentlyContinue) {
        break
    }
    Start-Sleep -Milliseconds 400
}
Write-Host "Tunnel ready - open the URL above." -ForegroundColor Green
Write-Host ""
Write-Host "Stop everything with:  Get-Process cloudflared | Stop-Process -Force; Get-NetTCPConnection -LocalPort $Port -State Listen | ForEach-Object { Stop-Process -Id `$_.OwningProcess -Force }"
