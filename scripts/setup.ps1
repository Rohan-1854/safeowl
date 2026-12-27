#Requires -RunAsAdministrator
# Run by the installer and by "Set up warnings" in the app. Safe to run again.
# Exit codes: 0 ready, 1 failed, 2 restart Windows then run again,
#             3 this version of Windows has no built-in Sysmon.
param([string]$Log)
# This runs as administrator, but a normal user can change %ProgramFiles% and
# the module path. Take both from Windows itself. This must stay first.
$env:PSModulePath = "$PSHOME\Modules"
$system = [Environment]::GetFolderPath('System')
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$ErrorActionPreference = 'Stop'
$marker = 'HKLM:\SOFTWARE\SafeOwl Setup'
$code = 1
if ($Log) { Start-Transcript -Path $Log -Force | Out-Null }
try {
    if (Get-Service Sysmon, Sysmon64 -ErrorAction SilentlyContinue) {
        # Only refresh settings that are ours. Anyone else's are left alone.
        if ((Get-ItemProperty $marker -ErrorAction SilentlyContinue).InstalledSysmon -eq 1) {
            & (Join-Path $system 'Sysmon.exe') -c (Join-Path $PSScriptRoot 'sysmon-config.xml') | Out-String
            if ($LASTEXITCODE -ne 0) { throw "Sysmon did not accept the new settings ($LASTEXITCODE)." }
        } else { 'Sysmon was already set up by someone else. Its settings were left alone.' }
        $code = 0
    } else {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
        if (-not $feature) { 'This version of Windows has no built-in Sysmon.'; $code = 3 }
        else {
            # Remembered, so uninstalling turns off only what we turned on.
            New-Item $marker -Force | Out-Null
            if ("$($feature.State)" -ne 'Enabled') {
                Set-ItemProperty $marker EnabledFeature 1
                Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart | Out-Null
            }
            $exe = Join-Path $system 'Sysmon.exe'
            if (-not (Test-Path $exe)) { 'Windows needs a restart first.'; $code = 2 }
            else {
                & $exe -accepteula -i (Join-Path $PSScriptRoot 'sysmon-config.xml') | Out-String
                if ($LASTEXITCODE -ne 0) { throw "Sysmon did not accept the setup ($LASTEXITCODE)." }
                Set-ItemProperty $marker InstalledSysmon 1
                $code = 0
            }
        }
    }
    if ($code -eq 0) {
        & (Join-Path $PSScriptRoot 'install-service.ps1') -Source (Join-Path $PSScriptRoot 'safeowl-service.exe')
        $code = $LASTEXITCODE
    }
} catch { "FAILED: $_"; $code = 1 }
finally { if ($Log) { Stop-Transcript | Out-Null } }
exit $code
