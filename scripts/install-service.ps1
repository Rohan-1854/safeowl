#Requires -RunAsAdministrator
# Installs or updates the SafeOwl background service.
# It runs under its own limited account, which may only read event logs and
# write to its own data folder. Undo with uninstall-service.ps1.
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\target\release\safeowl-service.exe'),
    [string]$Log
)
# This runs as administrator, but a normal user can change %ProgramFiles% and
# the module path. Take both from Windows itself. This must stay first.
$env:PSModulePath = "$PSHOME\Modules"
$system = [Environment]::GetFolderPath('System')
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$ErrorActionPreference = 'Stop'
$name = 'SafeOwl'
$account = "NT SERVICE\$name"
$programs = Join-Path $programFiles 'SafeOwl Service'
$exe = Join-Path $programs 'safeowl-service.exe'
$data = Join-Path $programData 'SafeOwl'

function Invoke-Tool([string]$Tool, [string[]]$Arguments) {
    $output = & "$system\$Tool" @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool $($Arguments -join ' ') failed: $output" }
}

if ($Log) { Start-Transcript -Path $Log -Force | Out-Null }
try {
    $Source = (Resolve-Path $Source).Path
    $existing = Get-Service $name -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $programs, $data | Out-Null
    if (-not $existing) {
        # Kept from an earlier install, or planted? Only an administrator can
        # make a folder that Administrators own.
        $owner = (Get-Acl $data).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin 'S-1-5-32-544', 'S-1-5-18') { throw "$data was not made by SafeOwl. Check that folder, remove it, then try again." }
    }
    if ($existing -and $existing.Status -ne 'Stopped') { Stop-Service $name; $existing.WaitForStatus('Stopped', '00:00:30') }

    Copy-Item $Source $exe -Force
    if (-not $existing) {
        New-Service -Name $name -BinaryPathName "`"$exe`"" -DisplayName 'SafeOwl' -StartupType Automatic `
            -Description 'Watches for suspicious activity and reports it. It cannot change or close anything.' | Out-Null
    }
    Invoke-Tool sc.exe @('config', $name, 'obj=', $account)
    Invoke-Tool sc.exe @('sidtype', $name, 'unrestricted')
    Invoke-Tool sc.exe @('privs', $name, 'SeChangeNotifyPrivilege/SeImpersonatePrivilege')
    Invoke-Tool sc.exe @('failure', $name, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/60000')

    # Also restart it after an orderly stop with an error, not only a crash.
    Invoke-Tool sc.exe @('failureflag', $name, '1')

    # Recorded commands can contain private details, so other accounts are kept out.
    Invoke-Tool icacls.exe @($data, '/setowner', '*S-1-5-32-544')
    Invoke-Tool icacls.exe @($data, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "${account}:(OI)(CI)M")

    # "Event Log Readers", by ID because the name differs between languages.
    try { Add-LocalGroupMember -SID 'S-1-5-32-573' -Member $account }
    catch [Microsoft.PowerShell.Commands.MemberExistsException] { }

    Start-Service $name
    Start-Sleep 4
    Get-CimInstance Win32_Service -Filter "Name='$name'" | Format-List Name, State, StartMode, StartName, PathName | Out-String
    $failure = Join-Path $data 'last-error.txt'
    if ((Get-Service $name).Status -ne 'Running') { throw "The service stopped. $(if (Test-Path $failure) { Get-Content $failure })" }
    & "$system\icacls.exe" $data | Out-String
    'DONE'
    $global:LASTEXITCODE = 0
} catch { "FAILED: $_"; exit 1 }
finally { if ($Log) { Stop-Transcript | Out-Null } }
