<#
.SYNOPSIS
    Registers or removes the pmfleet Windows Scheduled Task so the pmfleet Control Tower
    (http://127.0.0.1:8775/ or HTTPS with TLS/mTLS) starts automatically at sign-in / boot.

.DESCRIPTION
    Non-admin by default (-AtLogOn for current user). Runs from an isolated checkout
    ($env:LOCALAPPDATA\pmfleet\app) rather than a development working tree.
#>
[CmdletBinding()]
param(
    [string]$TaskName = "pmfleet",
    [string]$AppDir = (Join-Path $env:LOCALAPPDATA "pmfleet\app"),
    [string]$PythonExe = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1),
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8775,
    [ValidateSet("standalone", "relay", "global")]
    [string]$Role = "standalone",
    [string]$TlsCert = "",
    [string]$TlsKey = "",
    [string]$TlsCaCert = "",
    [switch]$AtStartup,
    [switch]$Unregister
)

$ErrorActionPreference = "Stop"

if ($Unregister) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'."
    } else {
        Write-Host "Scheduled task '$TaskName' is not registered."
    }
    return
}

if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe)) {
    throw "Python executable not found. Pass -PythonExe C:\path\to\python.exe."
}

$WebServerModule = Join-Path $AppDir "pmfleet\web_server.py"
if (-not (Test-Path -LiteralPath $WebServerModule)) {
    throw "Checkout not found at '$AppDir' (expected '$WebServerModule'). See deploy/README.md."
}

$StateDir = Join-Path $env:LOCALAPPDATA "pmfleet"
New-Item -ItemType Directory -Path $StateDir -Force | Out-Null

$ArgList = "-u -m pmfleet.web_server --host $BindHost --port $Port --role $Role"
if ($TlsCert -and $TlsKey) {
    $ArgList += " --tls-cert `"$TlsCert`" --tls-key `"$TlsKey`""
    if ($TlsCaCert) {
        $ArgList += " --tls-ca-cert `"$TlsCaCert`""
    }
}

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument $ArgList -WorkingDirectory $AppDir
$Trigger = if ($AtStartup) {
    New-ScheduledTaskTrigger -AtStartup
} else {
    New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
}
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 5 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "pmfleet Tri-OS Fleet Good-Minute SLO & Posture Control Tower (${BindHost}:${Port})" `
    -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
$Scheme = if ($TlsCert -and $TlsKey) { "https" } else { "http" }
Write-Host "Registered and started scheduled task '$TaskName' -> ${Scheme}://${BindHost}:${Port}/ (checkout: $AppDir)"
