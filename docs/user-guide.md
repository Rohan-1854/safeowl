# SafeOwl: user guide

SafeOwl shows what is running on your PC and warns about some suspicious activity. **It does not block or remove malware, so keep Microsoft Defender on.**

## Install
1. Run `SafeOwl_<version>_x64-setup.exe`. Windows asks for administrator permission. The installer is not signed yet, so Windows may show "Unknown publisher" or "Windows protected your PC". Continue only if you got it from the project's own page and its SHA-256 matches the published one.
2. The installer asks whether to turn on warnings. Read the note on privacy below, then choose. You can turn them on later under **Warnings > Set up warnings**.
3. If it asks you to restart, restart Windows, open SafeOwl and choose **Set up warnings** once more.

Warnings need a Windows 11 version that includes Sysmon. Without it, everything except the Warnings and Activity tabs works.

## Use
- **Apps:** what is running, who made it, and a Close button.
- **Warnings:** what looked suspicious and why.
  - **Stop it** closes the program. Unsaved work in it is lost.
  - **This was me** stops warnings for that exact program and command. Check **Show details** first if several signs are listed.
- **Activity:** programs that started recently, and what started them.
- **History:** what was busy earlier.

Closing the window keeps SafeOwl in the system tray. Right-click its icon to quit. To get notifications without opening it first, turn on **Start SafeOwl in the tray when I sign in**.

## A warning appeared. Now what?
1. Did you just install, update or run something? Then it is probably that.
2. If you do not recognise it, choose **Stop it** and run a full scan in Windows Security.
3. If you typed a password into something suspicious, change it from another device.

No warning does not prove that a PC is clean.

## Privacy
- SafeOwl catches some attacks, not most. No warning does not mean your PC is safe, so keep Microsoft Defender on.
- Windows' built-in Sysmon records which programs start and the commands they run. Commands can contain private details.
- SafeOwl keeps its records for 7 days on this PC and sends nothing over the network. Sysmon's own Windows log is separate and is kept until it is full.
- Other people's commands on a shared PC are hidden from you, and yours from them. Administrators can read everything.

## Uninstall
Use **Windows Settings > Apps > Installed apps > SafeOwl**. This removes the service, and turns Sysmon off if SafeOwl turned it on. Tick the box to delete app data if you also want the recorded activity removed.
