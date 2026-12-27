#Requires -RunAsAdministrator
# Removes the SafeOwl background service.
#   -DeleteData    also deletes recorded events and warnings
#   -RemoveSysmon  also turns off Windows' built-in Sysmon
#   -UndoSetup     turns off Sysmon only if setup.ps1 turned it on
param([switch]$DeleteData, [switch]$RemoveSysmon, [switch]$UndoSetup)
# This runs as administrator, but a normal user can change %ProgramFiles% and
# the module path. Take both from Windows itself. This must stay first.
$env:PSModulePath = "$PSHOME\Modules"
$system = [Environment]::GetFolderPath('System')
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$ErrorActionPreference = 'Stop'
$name = 'SafeOwl'
$marker = 'HKLM:\SOFTWARE\SafeOwl Setup'
if (Get-Service $name -ErrorAction SilentlyContinue) {
    Stop-Service $name
    try { Remove-LocalGroupMember -SID 'S-1-5-32-573' -Member "NT SERVICE\$name" } catch { Write-Warning $_ }
    & "$system\sc.exe" delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "The service could not be removed ($LASTEXITCODE)." }
}
$programs = Join-Path $programFiles 'SafeOwl Service'
for ($try = 0; (Test-Path $programs) -and $try -lt 10; $try++) {
    # The file can stay in use for a moment after the service stops.
    try { Remove-Item -Recurse -Force $programs } catch { Start-Sleep 1 }
}
$data = Join-Path $programData 'SafeOwl'
if ($DeleteData -and (Test-Path $data)) { Remove-Item -Recurse -Force $data }

$ours = if (Test-Path $marker) { Get-ItemProperty $marker }
$sysmon = Join-Path $system 'Sysmon.exe'
if (($RemoveSysmon -or ($UndoSetup -and $ours.InstalledSysmon)) -and (Test-Path $sysmon)) { & $sysmon -u | Out-Null }
if ($RemoveSysmon -or ($UndoSetup -and $ours.EnabledFeature)) {
    Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
}
if (($UndoSetup -or $RemoveSysmon) -and $ours) { Remove-Item -Recurse -Force $marker }
'SafeOwl service removed.'
exit 0
