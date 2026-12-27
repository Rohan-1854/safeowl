# Architecture and roadmap

## Today (0.5)
SafeOwl has two programs. The **service** listens all the time with few rights. The **app** shows results and can close programs, with the signed-in user's rights. Splitting them means the part that reads security logs can never change anything.

```mermaid
flowchart TB
  subgraph Windows
    SY[Sysmon log]
    PR[Running processes]
    SG[Signature checks]
  end
  subgraph SV[Service: limited account, read-only]
    EL[eventlog: follow and resume] --> EV[event: read safely]
    EV --> RU[rules: 31 Sigma rules]
    RU --> ST[(store: 7 days, SQLite)]
    ST --> IN[incidents: group and score]
    IN --> PI[pipe: 4 read-only questions]
  end
  subgraph AP[App: signed-in user]
    CL[client: checks who owns the pipe] --> WA[watch: notifications, This was me]
    SA[sampler and grouping] --> HI[(history, SQLite)]
    PU[publisher]
    TE[protect and terminate]
    WA --> UI[React window]
    SA --> UI
    PU --> UI
    UI --> TE
  end
  SY --> EL
  PI --> CL
  PR --> SA
  SG --> PU
```

### Path of a warning
1. A program starts, and Sysmon writes an event.
2. The service reads it and replaces forbidden characters.
3. Each rule checks it. A match is saved with the program, its parent and the ATT&CK technique.
4. Related matches become one story. Points: low 10, medium 30, high 60, critical 100. A story is worth checking at 30 and serious at 60.
5. The app asks for the stories, hides what the user marked as theirs, and shows a notification if one is serious.

### Decisions
| Decision | Why | Cost |
|---|---|---|
| Sysmon instead of our own driver | No kernel code, so a bug cannot crash Windows | Sees events after they happen and cannot block |
| Service is read-only | Attacking it gives no new power | The app must do the closing |
| Rust | Memory safety while reading untrusted text | Slower builds |
| Strict Sigma subset | A rule using something unsupported fails to load instead of silently never firing | Not every public rule works |
| Nothing leaves the PC | Commands can contain private details | No online reputation checks |

### Build and release
Every push is tested, checked for known vulnerable packages and built into an installer by GitHub Actions, in three parallel jobs. Releases are tested in a clean virtual machine and published by hand with a SHA-256. See [publishing](publishing.md).

## Roadmap
Order matters: measure first, then detect more, then act.

### 0.6: trust the warnings
- Measure false alarms over a week on several PCs, and tune the rules.
- Repeat the full attack test on every release, always reporting a fresh set.
- Sign the installer.

*Done when:* the results say how many wrong warnings a normal PC gets per week.

### 0.7: catch more
- Sigma correlation rules: several events in a time window, or in order. This suits attacks that look harmless one step at a time.
- More event types: network connections, DNS lookups and library loads, with noise measured first.
- Lower the points of programs with a verified publisher where that is safe.

*Done when:* the fresh detection score at least doubles from 11% without more false alarms.

### 0.8: help people act
- Export a warning as a report to share with someone who can help, after showing what it contains.
- A list of what starts with Windows, and what changed since last week.
- More languages.
- Signed rule updates that do not need a new installer. This adds the first network use, so it must be off until the user agrees.

### 1.0: ready for everyone
Signed, false alarms known and low, tested beside other antivirus products, and reviewed by someone outside the project.

### Later, to explore
- **Windows endpoint security platform.** It reached general availability in November 2026 and lets security apps watch *and block* without a kernel driver. The [first release](https://learn.microsoft.com/windows/win32/wesp/windows-endpoint-security-platform-portal) only accepts members of the Microsoft Virus Initiative. Microsoft says some capabilities will open to others later. That could become a second event source beside Sysmon.
- **Unusual behaviour for this PC,** learned locally, as a weak signal only.
- **Plain-language explanations from a small AI model on the PC.** It may explain a warning, never decide one, because an attacker controls the text it would read.

### Not planned
A kernel driver, replacing an antivirus, or secretly monitoring other people.

## What must change first
| For | Change |
|---|---|
| More event sources | Put `eventlog` behind a small interface, so rules do not care where an event came from |
| Correlation rules | Keep recent matches per program chain inside `store` |
| Rule updates | Signature check and version for rule files, with a fallback to the built-in ones |
