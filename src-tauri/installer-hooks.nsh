; Sets up and removes the background service. The installer is a 32-bit
; program, so Sysnative is needed to reach the real 64-bit PowerShell.
!define PG_POWERSHELL '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File'

!macro NSIS_HOOK_POSTINSTALL
  ; An existing service means the user already agreed, so just update it.
  ReadRegStr $R0 HKLM "SYSTEM\CurrentControlSet\Services\SafeOwl" "ImagePath"
  ${If} $R0 == ""
    MessageBox MB_YESNO|MB_ICONQUESTION "Turn on warnings about suspicious activity?$\r$\n$\r$\nThis turns on Windows' built-in Sysmon, which records which programs start and the commands they run. Commands can contain private details. The records stay on this PC, and SafeOwl keeps them for 7 days.$\r$\n$\r$\nSafeOwl adds to Microsoft Defender and does not replace it. You can turn this on later in the app." /SD IDNO IDNO pg_setup_done
  ${EndIf}
  DetailPrint "Setting up warnings. This can take a few minutes..."
  nsExec::ExecToLog '${PG_POWERSHELL} "$INSTDIR\service\setup.ps1" -Log "$INSTDIR\service\setup.log"'
  Pop $R0
  ${If} $R0 == "0"
    DetailPrint "Warnings are on."
  ${ElseIf} $R0 == "2"
    MessageBox MB_OK|MB_ICONINFORMATION "Restart Windows, then open SafeOwl and choose $\"Set up warnings$\" to finish." /SD IDOK
  ${ElseIf} $R0 == "3"
    MessageBox MB_OK|MB_ICONINFORMATION "This version of Windows does not include Sysmon, so warnings are not available. The rest of SafeOwl works. Installing the latest Windows 11 updates may add it." /SD IDOK
  ${Else}
    MessageBox MB_OK|MB_ICONEXCLAMATION "Warnings could not be turned on. The rest of SafeOwl works.$\r$\n$\r$\nDetails: $INSTDIR\service\setup.log" /SD IDOK
  ${EndIf}
  pg_setup_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    DetailPrint "Removing the background service..."
    ${If} $DeleteAppDataCheckboxState = 1
      nsExec::ExecToLog '${PG_POWERSHELL} "$INSTDIR\service\uninstall-service.ps1" -UndoSetup -DeleteData'
    ${Else}
      nsExec::ExecToLog '${PG_POWERSHELL} "$INSTDIR\service\uninstall-service.ps1" -UndoSetup'
    ${EndIf}
    Pop $R0
    ${If} $R0 != "0"
      MessageBox MB_OK|MB_ICONEXCLAMATION "The background service could not be removed completely (code $R0)." /SD IDOK
    ${EndIf}
    Delete "$INSTDIR\service\setup.log"
  ${EndIf}
!macroend
