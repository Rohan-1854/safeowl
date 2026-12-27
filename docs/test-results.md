# Test results

SafeOwl was called PC Guardian up to version 0.4.2. Detection and cost were measured on 0.4.2, on 27 December 2026. Version 0.5.0 changes the name and icon, not the rules. Tested in a separate Windows 11 Pro (build 26200) virtual machine with no network and Microsoft Defender on.

## Does it catch attacks?
**Some, and far from all.** Do not rely on it as your protection. Microsoft Defender does that job.

We ran harmless attack simulations from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) that work offline. A test counts as caught if it raised a medium or high warning.

| Tests | Caught | Ran | Blocked by Defender | Broken test |
|---|---|---|---|---|
| First set, version 0.4.1 | 6 (10%) | 58 | 13 | 4 |
| First set, version 0.4.2 | 23 (40%) | 57 | 14 | 4 |
| **Fresh set, version 0.4.2** | **10 (11%)** | 89 | 3 | 2 |

"Ran" leaves out blocked and broken tests. The fresh set is the fair number, because the new rules were written after studying the first set. We had seen the names of the fresh tests, but not their results.

Many missed tests are everyday commands, such as showing the PC's name. A warning for each would hide the ones that matter. Others are real gaps:
- code hidden inside another program using newer methods
- ordinary-looking programs added to startup
- downloads made by PowerShell or less common Windows tools
- files copied out of the PC

Limits of this test: up to three tests per technique in the first set; 10 of the 89 offline registry tests in the fresh set; 27 techniques in all. Defender's exclusion for the test files' own folder may have let some tests run that it would normally block. After the run, the rule for fake Windows names was made stricter and checked by unit tests, but the full run was not repeated.

## Does it raise false alarms?
Not measured yet. That needs several days of normal use. The test runs did expose one, now fixed: Defender's own message window triggered a serious warning.

## What does it cost?
During 27 minutes of attack tests (about 4,900 events), the service used 0.15% of one processor core and 13 MB of memory.

## Does installing work?
Version 0.5.0 passed these on a clean PC: install and choose Yes, a warning with its notification, installing over itself, uninstall while the app is open, silent reinstall with earlier warnings kept, and removing the records. The table is from 0.4.1 and 0.4.2.

| Check | Result |
|---|---|
| Install and choose Yes (0.4.1) | Passed |
| Silent install, which counts as No, then turn warnings on by running the setup script | Passed, 26 seconds |
| Update from 0.4.1 with warnings on | Passed, 21 seconds, history kept |
| Restart Windows | Passed, service starts by itself |
| Notification appears | Passed |
| End a fake `svchost.exe` in `C:\Windows\Temp` | Passed |
| Uninstall while the app is open | Passed, Sysmon turned off again, records kept |
| Reinstall | Passed, earlier warnings still there |
| Remove the records too | Passed, using the uninstall script |

Not tested: the "Set up warnings" button's own administrator prompt, the case where Windows needs a restart before setup can finish, Windows versions without Sysmon, and PCs with other antivirus products.
