#Requires -RunAsAdministrator
# Turns on Windows' built-in Sysmon with SafeOwl's settings.
# Undo: sysmon -u ; Disable-WindowsOptionalFeature -Online -FeatureName Sysmon
param([string]$Log)
# This runs as administrator, but a normal user can change %ProgramFiles% and
# the module path. Take both from Windows itself. This must stay first.
$env:PSModulePath = "$PSHOME\Modules"
$system = [Environment]::GetFolderPath('System')
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$ErrorActionPreference = 'Stop'
if ($Log) { Start-Transcript -Path $Log -Force | Out-Null }
try {
    if (Get-Service Sysmon, Sysmon64 -ErrorAction SilentlyContinue) {
        throw 'Sysmon is already set up on this PC. Its settings were left alone.'
    }
    $result = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart
    "Restart needed: $($result.RestartNeeded)"
    $exe = Join-Path $system 'Sysmon.exe'
    if (-not (Test-Path $exe)) { throw 'Windows needs a restart before Sysmon can be set up. Restart, then run this again.' }
    & $exe -accepteula -i (Join-Path $PSScriptRoot 'sysmon-config.xml') | Out-String
    "Sysmon exit code: $LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { throw 'Sysmon did not accept the setup.' }
    Start-Sleep 3
    Get-Service Sysmon* | Format-Table Name, Status, StartType | Out-String
    & "$system\wevtutil.exe" gl Microsoft-Windows-Sysmon/Operational | Out-String
    'DONE'
} catch { "FAILED: $_"; exit 1 }
finally { if ($Log) { Stop-Transcript | Out-Null } }
