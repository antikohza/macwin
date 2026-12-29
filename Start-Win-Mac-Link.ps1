param(
    [int]$Port = 24800,
    [int]$AnticoPort = 8765,
    [int]$AnticoBootPort = 8767,
    [switch]$RestartAntico,
    [switch]$NoKvm,
    [switch]$NoBeacon,
    [string]$Bind = "",
    [string]$PskFile = "",
    [string]$LogFile = ""
)

$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

if ($Port -lt 1 -or $Port -gt 65533) {
    Write-Host "ERROR: -Port must be between 1 and 65533 (UDP moves use Port+1, discovery uses Port+2)." -ForegroundColor Red
    exit 2
}

$LogDir = Join-Path $env:USERPROFILE ".mecawin\logs"
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

function Test-LocalHealth {
    param([int]$CheckPort)
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$CheckPort/healthz" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        return ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300)
    } catch {
        return $false
    }
}

function Find-AnticoExe {
    $candidates = @(
        (Join-Path $env:ProgramFiles "antico\antico.exe"),
        (Join-Path $env:USERPROFILE ".local\bin\antico.exe"),
        (Join-Path $env:USERPROFILE ".antico\bin\antico.exe"),
        (Join-Path $env:LOCALAPPDATA "antico\antico.exe")
    )
    $cmd = Get-Command "antico.exe" -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    return $null
}

function Find-TailscaleExe {
    $cmd = Get-Command "tailscale.exe" -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    $pf = Join-Path $env:ProgramFiles "Tailscale\tailscale.exe"
    if (Test-Path $pf) { return $pf }
    return $null
}

function Stop-StaleKvmClient {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            (
                ($_.Name -match "^python" -and $_.CommandLine -match "(run\.py\s+client|lan_kvm\.cli\s+client)") -or
                ($_.Name -match "^lan-kvm(\.exe)?$" -and $_.CommandLine -match "\bclient\b")
            )
        } |
        ForEach-Object {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
}

function Stop-AnticoServeOnly {
    param(
        [int]$TargetPort,
        [int]$BootPort
    )

    $task = Get-ScheduledTask -TaskName "AnticoDaemon" -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName "AnticoDaemon" -ErrorAction SilentlyContinue
    }

    # Only terminate antico.exe serve instances targeting $TargetPort, never antico-boot ($BootPort).
    $portRegex = "--port\s+$TargetPort(\s|$)"
    $bootRegex = "--port\s+$BootPort(\s|$)"
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -eq "antico.exe" -and
            $_.CommandLine -match "\bserve\b" -and
            $_.CommandLine -notmatch $bootRegex -and
            $_.CommandLine -match $portRegex
        } |
        ForEach-Object {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }

    # Fallback: if an antico.exe process is still listening on $TargetPort (default port omitted from CLI), stop that PID.
    $conns = Get-NetTCPConnection -LocalPort $TargetPort -State Listen -ErrorAction SilentlyContinue
    foreach ($conn in $conns) {
        $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
        if ($proc -and $proc.ProcessName -eq "antico") {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}

function Wait-PortFree {
    param([int]$CheckPort, [int]$MaxSeconds = 5)
    $deadline = (Get-Date).AddSeconds($MaxSeconds)
    while ((Get-Date) -lt $deadline) {
        $busy = Get-NetTCPConnection -LocalPort $CheckPort -State Listen -ErrorAction SilentlyContinue
        if (-not $busy) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Get-TailscaleServeProxy {
    param(
        $ServeStatus,
        [int]$HttpsPort
    )
    if (-not $ServeStatus -or -not $ServeStatus.Web) { return $null }
    $suffix = ":$HttpsPort"
    foreach ($prop in $ServeStatus.Web.PSObject.Properties) {
        if ($prop.Name -like "*$suffix") {
            $handlers = $prop.Value.Handlers
            if ($handlers -and $handlers."/") {
                return [string]$handlers."/".Proxy
            }
        }
    }
    return $null
}

function Ensure-TailscaleServeRoute {
    param(
        [string]$TsExe,
        $ServeStatus,
        [int]$HttpsPort,
        [string]$ExpectedTarget
    )
    $existing = Get-TailscaleServeProxy -ServeStatus $ServeStatus -HttpsPort $HttpsPort
    if ($existing) {
        if ($existing.TrimEnd("/") -eq $ExpectedTarget.TrimEnd("/")) {
            Write-Host "      Tailscale Serve :$HttpsPort already mapped -> $ExpectedTarget" -ForegroundColor Green
            return
        }
        Write-Host "      WARNING: Tailscale Serve :$HttpsPort is mapped to another target ($existing); refusing to overwrite." -ForegroundColor Yellow
        return
    }

    $tsArgs = @("serve", "--bg")
    if ($HttpsPort -ne 443) {
        $tsArgs += "--https=$HttpsPort"
    }
    $tsArgs += $ExpectedTarget

    $output = & $TsExe @tsArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "      WARNING: tailscale serve failed (exit $LASTEXITCODE): $output" -ForegroundColor Yellow
        Write-Host "      Remediation: run 'tailscale set --operator=$env:USERNAME' or re-run PowerShell as Administrator." -ForegroundColor Yellow
        return
    }
    Write-Host "      Tailscale Serve :$HttpsPort mapped -> $ExpectedTarget" -ForegroundColor Green
}

function Test-PythonVersionOk {
    param(
        [string]$Exe,
        [string[]]$PrefixArgs = @()
    )
    try {
        & $Exe @PrefixArgs -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

Write-Host "=== Win-Mac Link (powered by antico) ===" -ForegroundColor White

# 1. Stop stale KVM client process
Write-Host "[1/4] Cleaning up any stale KVM client..."
Stop-StaleKvmClient

# 2. Ensure antico daemon is healthy
Write-Host "[2/4] Checking antico daemon on 127.0.0.1:$AnticoPort ..."
$AnticoExe = Find-AnticoExe
$AnticoCfg = Join-Path $env:USERPROFILE ".antico\config.json"

if ($RestartAntico) {
    Write-Host "      Restart requested - stopping antico serve on port $AnticoPort (keeping antico-boot on $AnticoBootPort)..."
    Stop-AnticoServeOnly -TargetPort $AnticoPort -BootPort $AnticoBootPort
    $portFree = Wait-PortFree -CheckPort $AnticoPort -MaxSeconds 5
    if (-not $portFree) {
        Write-Host "      ERROR: Port $AnticoPort is still occupied after 5s; aborting antico restart." -ForegroundColor Red
        exit 1
    }
}

if (-not (Test-LocalHealth -CheckPort $AnticoPort)) {
    $task = Get-ScheduledTask -TaskName "AnticoDaemon" -ErrorAction SilentlyContinue
    if ($task) {
        Write-Host "      Starting Scheduled Task 'AnticoDaemon'..."
        Start-ScheduledTask -TaskName "AnticoDaemon" -ErrorAction SilentlyContinue
    } elseif ($AnticoExe -and (Test-Path $AnticoCfg)) {
        $AnticoOutLog = Join-Path $LogDir "antico_start.log"
        $AnticoErrLog = Join-Path $LogDir "antico_start.err.log"
        Write-Host "      Starting $AnticoExe serve (logs: $AnticoOutLog)..."
        Start-Process -FilePath $AnticoExe `
            -ArgumentList "serve --config `"$AnticoCfg`" --port $AnticoPort" `
            -RedirectStandardOutput $AnticoOutLog `
            -RedirectStandardError $AnticoErrLog `
            -WindowStyle Hidden
    } else {
        Write-Host "      WARNING: antico daemon not installed or missing config ($AnticoCfg)." -ForegroundColor Yellow
        Write-Host "      Run antico-setup-windows-x64.exe from https://github.com/antikohza/antico/releases/latest" -ForegroundColor Yellow
    }

    $healthy = $false
    for ($i = 0; $i -lt 32; $i++) {
        Start-Sleep -Milliseconds 250
        if (Test-LocalHealth -CheckPort $AnticoPort) {
            $healthy = $true
            break
        }
    }
    if ($healthy) {
        Write-Host "      antico is HEALTHY on 127.0.0.1:$AnticoPort" -ForegroundColor Green
    } else {
        Write-Host "      WARNING: antico /healthz did not answer after 8s on 127.0.0.1:$AnticoPort" -ForegroundColor Yellow
        if ($task) {
            $taskInfo = Get-ScheduledTaskInfo -TaskName "AnticoDaemon" -ErrorAction SilentlyContinue
            if ($taskInfo) {
                Write-Host "      AnticoDaemon info: LastRunTime=$($taskInfo.LastRunTime) LastTaskResult=$($taskInfo.LastTaskResult) MissedRuns=$($taskInfo.NumberOfMissedRuns)" -ForegroundColor Yellow
            }
        }
        Write-Host "      Check logs in $LogDir" -ForegroundColor Yellow
    }
} else {
    Write-Host "      antico is already HEALTHY on 127.0.0.1:$AnticoPort" -ForegroundColor Green
}

# Check optional pre-login boot task
$bootTask = Get-ScheduledTask -TaskName "antico-boot" -ErrorAction SilentlyContinue
if ($bootTask -and -not (Test-LocalHealth -CheckPort $AnticoBootPort)) {
    Start-ScheduledTask -TaskName "antico-boot" -ErrorAction SilentlyContinue
}

# 3. Inspect and apply missing Tailscale Serve HTTPS routes (never clobber unrelated routes)
Write-Host "[3/4] Checking Tailscale Serve routes..."
$TsExe = Find-TailscaleExe
if ($TsExe) {
    $serveStatus = $null
    $statusRaw = & $TsExe serve status --json 2>&1
    if ($LASTEXITCODE -eq 0 -and $statusRaw) {
        try {
            $serveStatus = ($statusRaw -join "`n") | ConvertFrom-Json
        } catch {
            Write-Host "      WARNING: Could not parse 'tailscale serve status --json': $_" -ForegroundColor Yellow
        }
    } else {
        Write-Host "      WARNING: 'tailscale serve status --json' exited $LASTEXITCODE." -ForegroundColor Yellow
        Write-Host "      Remediation: run 'tailscale set --operator=$env:USERNAME' or re-run PowerShell as Administrator." -ForegroundColor Yellow
    }

    Ensure-TailscaleServeRoute -TsExe $TsExe -ServeStatus $serveStatus -HttpsPort 443 -ExpectedTarget "http://127.0.0.1:$AnticoPort"
    if ($bootTask) {
        Ensure-TailscaleServeRoute -TsExe $TsExe -ServeStatus $serveStatus -HttpsPort 8443 -ExpectedTarget "http://127.0.0.1:$AnticoBootPort"
    }
} else {
    Write-Host "      WARNING: tailscale.exe not found; skipping Serve check." -ForegroundColor Yellow
}

if ($NoKvm) {
    Write-Host "[4/4] Skipping KVM client (-NoKvm)."
    exit 0
}

# 4. Launch Mecawin KVM client
Write-Host "[4/4] Starting Mecawin KVM client on TCP $Port / UDP $($Port + 1) moves / UDP $($Port + 2) discovery..."
$PythonExe = $null
$PythonPrefix = @()
$LanKvmExe = (Get-Command "lan-kvm.exe" -ErrorAction SilentlyContinue).Source

$pyCmd = (Get-Command "python.exe" -ErrorAction SilentlyContinue).Source
if ($pyCmd -and (Test-PythonVersionOk -Exe $pyCmd)) {
    $PythonExe = $pyCmd
}
if (-not $PythonExe) {
    $pyLauncher = (Get-Command "py.exe" -ErrorAction SilentlyContinue).Source
    if ($pyLauncher -and (Test-PythonVersionOk -Exe $pyLauncher -PrefixArgs @("-3"))) {
        $PythonExe = $pyLauncher
        $PythonPrefix = @("-3")
    }
}

$extraArgs = @("--port", "$Port")
if ($NoBeacon) { $extraArgs += "--no-beacon" }
if ($Bind) { $extraArgs += @("--bind", $Bind) }
if ($PskFile) { $extraArgs += @("--psk-file", $PskFile) }
if ($LogFile) { $extraArgs += @("--log-file", $LogFile) }

if ($PythonExe -and (Test-Path (Join-Path $ScriptDir "run.py"))) {
    $clientArgs = $PythonPrefix + @("-u", "run.py", "client") + $extraArgs
    & $PythonExe @clientArgs
    exit $LASTEXITCODE
} elseif ($LanKvmExe) {
    $clientArgs = @("client") + $extraArgs
    & $LanKvmExe @clientArgs
    exit $LASTEXITCODE
} else {
    Write-Host "ERROR: Neither Python 3.9+ (with run.py) nor lan-kvm.exe was found on PATH." -ForegroundColor Red
    exit 1
}
