# GDIDie v2.1.0 on Windows 11

**Local evaluation • 19 December 2026 • First-party test**

## What the run established

| Check | Result |
|---|---|
| Plan and preview | Plan returned 14 checks. The dry run skipped writes. All 13 baseline comparisons matched. |
| Offline Test | Inconclusive because no network baseline was available. The same 13 comparisons matched. During an active transaction, Test skipped. |
| Apply twice | Both passed. The second reported a configuration match. |
| First restart | All five monitored services were disabled and stopped. Verify passed 14 checks on the published build and 15 on the local candidate. |
| Backup integrity | Primary and backup files had matching SHA-256 hashes. The state directory had permission inheritance disabled. That single flag does not establish who can access it. |
| Backup temporarily moved aside | **Published Verify still passed.** The local patch flagged RecoveryBackup and returned exit code 1. It passed after the backup was returned. |
| Undo | Reported success. Immediately afterwards, all 13 comparisons matched the initial snapshot. |
| Recovery boot | All 13 comparisons still matched. Verify reported no active baseline, a repeat Undo skipped changes and none of the three transaction files remained. |
| Runtime | Four of five service samples matched the original running or stopped status. Delivery Optimization (DoSvc) was initially running and was stopped when sampled 68 seconds after the last boot. Its startup type had returned to Automatic. There was no later runtime sample. |

## How to interpret the result

Windows stalled with a black display during the restart after Undo. The guest disk read and write counters stayed unchanged and the guest did not respond to keyboard input. I saved the log and used VirtualBox's reset control on the disposable guest. The final check therefore measures persistence through a recovery boot. After the test finished, the guest also remained powered on with idle disk counters following its scheduled shutdown. I powered off the disposable VM through VirtualBox after saving the evidence. The cause of these stalls is unknown.

The 13 comparisons cover five configured service start values, the hosts file bytes, policy key existence, four policy values, the set of GDIDie firewall rule names and the count of legacy enforcement tasks. The harness used the release's own read functions for the first 11 and separate Windows inventory queries for the last two. These checks cannot establish whole-system equivalence. Running and stopped states were sampled separately.

The isolated VM had no network adapter. It could not measure actual identifier traffic, confirm a reduction, exercise live JEV or test Windows Update. The evaluation desktop displayed an expired-license watermark. No activation was attempted. This run did not cover Windows 10 or the final v2.1.1 build.

## Environment and provenance

Windows 11 Enterprise Evaluation, OS 10.0.26300.0, Windows PowerShell 5.1.26100.9444, elevated inside VirtualBox 7.2.22. The VM used three virtual CPUs, 4 GiB RAM, UEFI, Secure Boot and virtual TPM 2.0. No host folders were shared. GDIDie configuration changes were confined to the VM.

- [Published v2.1.0](https://github.com/alohatracker/GDIDie/releases/tag/v2.1.0) standalone SHA-256 verified in guest and against the locally archived release checksum — `e3efedc3382e32ebecb6866dd9cb6cfd9893afbdda41b340c17fef93a710ce1e`
- Local candidate SHA-256 — `031aab9451e7e03545f234890d595551ed345a28c81b7e79285bec59349f28ef`. Only its Verify path was exercised in this VM. The v2.1.1 release includes the backup check.
- The [guest log](Windows11-guest.txt) contains the guest's LAB records in sequence. The harness wrote timestamps using the guest clock. Firmware output is excluded.
