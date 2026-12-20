# Release validation

| Target | Evidence |
|---|---|
| Windows PowerShell 5.1 x64 | Local fixture and smoke tests |
| PowerShell 7 x64 | Local fixture and smoke tests |
| Windows 11 x64 | [Elevated offline VM results](Windows11.md) for v2.1.0 and the preview backup check. The final v2.1.1 build has no full VM run. |
| Windows 10 x64 | Elevated end-to-end validation pending |
| Managed devices | Organization policy may override settings. Administrator review required |
| 32-bit shells and non-Windows hosts | Unsupported for Windows operations |

## Before a production release

Use disposable Windows 10 and 11 VMs with snapshots. Never run Apply on a shared CI runner. Use a synthetic hosts file, a service already disabled, existing local policy values and an unrelated firewall rule with a similar display name. Start from a known clean VM. Keep Jev disabled.

1. Capture the hosts file existence and SHA-256, relevant registry value types and values, service runtime state, all rule identifiers and scheduled tasks.
2. Verify Plan and WhatIf produce no resource mutations. Check structured report shape and documented exit codes.
3. Exercise Apply, repeat Apply, Verify, restart, Undo, restart and compare with the original baseline. Confirm unrelated rules survive. Repeat after changing the baseline.
4. Repeat with network disconnected. Test should return INCONCLUSIVE without changing configuration. Check restored network availability separately on a connected VM.
5. Interrupt a write in the disposable VM, restart and inspect the journal. Check reverse-order restoration, external edit conflicts and backup recovery. Test a missing policy key and the platform's optional restore-point behavior.
6. Confirm the state directory and new files are private on English and localized Windows. Validate ACLs again after subsequent atomic replacements. Roll the VM back to its original snapshot.

Keep version, OS build, shell version and redacted results with the release. Never publish state files. A passing fixture suite alone is insufficient for production approval.
