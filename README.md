# SafeOwl

SafeOwl is a free Windows app that shows what is running on your PC, who made it and what was busy earlier. It also warns about some suspicious activity, in plain language.

An owl sees in the dark and stays alert. SafeOwl helps you notice what happens quietly on your PC.

![SafeOwl listing running apps, with one serious warning to check](docs/screenshot.png)

**It warns about some suspicious behaviour but does not block or remove malware.** Keep Microsoft Defender on.

## Highlights
| | |
|---|---|
| **Detection** | 31 Sigma-format rules mapped to MITRE ATT&CK, each with a matching and a non-matching test event |
| **Measured** | 40% of attack simulations caught on the tuning set (10% before tuning), **11% on fresh ones**. [How it was tested](docs/test-results.md) |
| **Light** | 0.15% of one processor core and 13 MB of memory for the service during the attack tests |
| **Limited rights** | The service runs under its own restricted account, is read-only and sends nothing over the network |
| **Tested** | 58 automated tests, plus install, update and uninstall runs on a clean Windows 11 virtual machine |

**Built with:** Rust, TypeScript, React, Tauri, SQLite, Sysmon, PowerShell, NSIS and GitHub Actions.

**Security topics it covers:** detection engineering, Windows event logs, process trees, threat modelling, least privilege, attack simulation with Atomic Red Team, and code signature checks.

## How it works
```mermaid
flowchart LR
  W[Windows activity] --> S[Sysmon log]
  S --> G[SafeOwl service<br/>limited account]
  R[31 Sigma rules] --> G
  G --> D[(7 days of events)]
  G -->|read-only local pipe| A[SafeOwl app]
  P[Running processes] --> A
  A --> U[Plain-language warnings]
```

For the full design, the reasons behind it and what is planned next, read [architecture and roadmap](docs/architecture.md).

## Install
> **Beta:** this is an early public version. False alarms in everyday use have not been measured yet.

Needs 64-bit Windows 11. Download `SafeOwl_<version>_x64-setup.exe` from the [Releases page](https://github.com/Rohan-1854/safeowl/releases) and run it. It is not signed yet, so Windows may show "Unknown publisher". Compare the file with `SHA256SUMS.txt` from the same release first:
```
Get-FileHash ".\SafeOwl_0.5.1_x64-setup.exe"
```

New here? Read the [user guide](docs/user-guide.md). The [threat model](docs/threat-model.md) lists what it defends against and what it does not.

## What you can use it for
**Every day**
- **"Why is my PC slow?"** Open **Apps** to see what is using the processor and memory, grouped by app instead of dozens of processes.
- **"What was busy an hour ago?"** **History** keeps 7 days, recorded while the app is open or in the tray.
- **"What is this program?"** See its verified publisher, where its file is, and what started it.
- **"This app is stuck."** Close it. SafeOwl refuses to close what Windows needs.

**Staying safer**
- **Spot disguises,** such as `photo.jpg.exe` or a fake `svchost.exe` outside the Windows folder.
- **Notice quiet changes,** such as a new administrator account, a new startup entry, or recovery being turned off.
- **Get a plain explanation.** Each warning says what happened, why it matters and what to do.
- **Help family or friends.** Check together what has been running on their PC, on that PC.

**Learning cyber security**
- See real Windows activity matched to [MITRE ATT&CK](https://attack.mitre.org/) techniques.
- Read and write detection rules in the Sigma format, with a test for each rule.
- Follow which program started which, as an analyst would.
- Study an honest [threat model](docs/threat-model.md) and [measured results](docs/test-results.md), including what it misses.

**What it is not for:** replacing an antivirus, proving that a PC is clean, watching other people without their knowledge, or managing many PCs from one place.

## What it does
- Groups processes into apps by the exact file they run from, so a lookalike in another folder gets its own row.
- Shows the verified publisher from Windows' own signature checks.
- Closes an app after confirmation. It refuses processes Windows needs, and checks the process start time so a reused ID cannot hit the wrong program.
- Keeps 7 days of history in `%LOCALAPPDATA%\app.safeowl.desktop\history.db`, recorded only while the app is open or in the system tray.
- Checks activity against 31 rules, explained in plain language with the MITRE ATT&CK technique. It caught 11% of fresh attack simulations, so it adds to Microsoft Defender and does not replace it. See [test results](docs/test-results.md).
- Combines related signals into one scored warning. Weak signals stay quiet unless several happen together.
- Sends a Windows notification for serious warnings while the app is open or in the tray. Closing the window keeps it in the tray. Starting with Windows is off until you turn it on.
- "This was me" silences that exact rule, program file and command, and can be undone. The marks are stored in the app's own history file, not in the service.
- "Stop it" closes the program behind a warning, with the same confirmation and checks as closing an app.
- Shows what started what, for any recent program or warning.
- Sends nothing over the network.

## Background service
`safeowl-service` reads Windows' built-in Sysmon log and keeps 7 days of events in `C:\ProgramData\SafeOwl`.
- It runs as `NT SERVICE\SafeOwl`, a limited account that can read event logs, not as SYSTEM.
- It is read-only. The window can ask four questions and cannot make it change anything.
- Commands run by another account are hidden, because they can contain passwords.
- The window checks who owns the connection, so another program cannot pose as the service.

The installer sets this up after asking. For development, set it up from an administrator PowerShell, after `cargo build --release -p safeowl-service`:
```
powershell -ExecutionPolicy Bypass -File scripts\enable-sysmon.ps1
powershell -ExecutionPolicy Bypass -File scripts\install-service.ps1
```
Update the app and the service together: run `install-service.ps1` again after building a new version. An app and service from different versions may not understand each other.

Remove with `scripts\uninstall-service.ps1`. Add `-DeleteData` or `-RemoveSysmon` to remove those too.

## Rules
`rules/rules.yml` uses the Sigma format. Each rule needs a matching and a non-matching event in `rules/samples.yml`, checked by the tests. Points per rule: low 10, medium 30, high 60, critical 100. Each rule counts once per story; 30 is worth checking and 60 is serious. Unsupported Sigma features are refused when loading.

## Layout
| Folder | Contents |
|---|---|
| `crates/core` | Sampling, publisher checks, protection rules, termination, history, and what deserves attention. No interface code, so the service reuses it. |
| `crates/service` | The background service: events, rules, scoring, process tree, and the pipe. |
| `rules` | Detection rules and their test samples. |
| `src-tauri` | Desktop shell, tray, notifications, and the commands the window may call. |
| `src` | React interface. |

## Commands
Needs Node.js, Rust, and the Microsoft C++ Build Tools.
```
npm install
npm run tauri dev      # run while developing
npm run installer      # create the installer, including the service
npm test               # interface tests
cargo test --workspace # Rust tests, which end only processes they start
```

To publish a version, follow [publishing](docs/publishing.md).

## License
[MIT](LICENSE). Included software: [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
