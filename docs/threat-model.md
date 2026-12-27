# Threat model

Covers SafeOwl 0.5.0. "Tested" means an automated test or a run on a real PC, not a proof.

## What it is for
Helping one person on a home PC notice suspicious programs and understand them. It is a second pair of eyes next to Microsoft Defender. It does not block, remove or quarantine anything.

## What needs protecting
1. The PC's stability: the app can end programs.
2. The user's privacy: recorded commands can contain passwords or file names.
3. The truth of what is shown: a false "all is well" is worse than no tool.
4. The service's rights: it can read security logs that a normal account cannot.

## Boundaries
| From | To | What crosses |
|---|---|---|
| Any program | Sysmon log | Names, paths and commands chosen by that program. All untrusted. |
| Sysmon log | Service (`NT SERVICE\SafeOwl`) | Event XML |
| Any local program | Service pipe | One JSON request, at most 4096 bytes |
| Service | App (signed-in user) | Status, warnings, process records |
| App window (web view) | App commands | Requests to end programs, mark warnings, change autostart |

## Threats and answers
| Threat | Answer | State |
|---|---|---|
| A program calls itself `explorer.exe` to look trusted | Apps are grouped by full path, publishers come from Windows signature checks, launchers are trusted only in the exact folders Windows runs them from | Tested |
| A reused process ID makes the app end the wrong program | The start time must match | Tested |
| The app is used to end something Windows needs | Protected programs are refused in the Rust code, not only in the window | Tested |
| A fake service feeds the app false reports | The app checks which account owns the pipe | Tested |
| A local program uses the service to gain rights or change data | The service has four read-only questions, refuses unknown ones and runs as a limited account | Tested |
| Malware in a writable folder inside `C:\Windows`, such as `Temp`, is treated as part of Windows, so it cannot be ended | Only the exact system folders count | Tested. This was a real flaw up to 0.4.1 |
| Another account's commands leak | They are removed for every viewer who is not that account | Tested |
| Text in a file name or command injects code into the window | Text is rendered as text, with a strict content security policy | By design, no dedicated test |
| A flood of weaker signals hides a serious one | Separate limits per level, both for display and for storage | Tested for weak signals |
| Odd characters in a name or command hide an event from every rule | Forbidden characters are replaced, and events that still cannot be read are counted and reported | Tested. This was a real flaw up to 0.4.0 |
| A local program stops the service by connecting and hanging up | A failed connection is skipped, and Windows restarts the service after an error | Tested with 3,200 quick hang-ups |
| Folder settings (`%ProgramFiles%`, the PowerShell module path) are changed so that setup runs someone else's code as administrator | Setup scripts take the folders from Windows and load only Windows' own modules | By design, no dedicated test |
| A withdrawn certificate still looks trusted | A certificate Windows already knows is withdrawn counts as invalid | By design, no dedicated test |
| A swapped file inherits "This was me" or counts as a repeat | The mark and the repeat check include the file's hash. Commands too long to store in full cannot be marked | Tested for repeats |
| The service silently stops hearing events | It resumes from a bookmark and compares its place with the log every 10 seconds | Tested. This was a real fault up to 0.3.0 |
| Another program changes the setup script before it runs as administrator | The app only starts it from Program Files, which needs administrator rights to change | By design, no dedicated test |

## Known gaps
- **An attacker with administrator rights wins.** They can stop Sysmon or the service, clear the log or edit the database. The app reports a stopped service, but not every kind of tampering.
- **Malware running as the user** can edit the app's own history file, including "This was me" marks, or close the app. The service's records are out of its reach.
- **Most attacks are missed.** There are 31 rules, which caught 11% of fresh attack simulations ([test results](test-results.md)). Attackers can also read the rules and avoid them.
- **Broad stories.** Programs started from one terminal or tool can share a warning, and "This was me" then covers all of its important signals.
- **Not everything is recorded.** The Sysmon configuration leaves out events to limit noise.
- **No notification while the app is closed.** The service records, but only the app or its tray icon notifies.
- **The installer is not signed**, so a user cannot yet verify where it came from.
- **Stored commands are not encrypted.** Protection is by folder permissions, and administrators can read them.

- **Withdrawn certificates may be missed.** The app stays offline, so it only knows what Windows has already downloaded.
- **The service can be kept busy.** A program holding all 16 connections makes the app report a problem, not hide one.

## Outside the scope
Kernel-level malware, physical access, attacks on Windows itself, and business networks.
