# Recovery and migration

## Transition from v1

Run the read-only -LegacyReview command. RECORDED means a recognized value exists. It does not establish that the saved value predates every application. UNKNOWN means the value cannot be inferred safely. REVIEW identifies resources for which the old snapshot does not prove ownership. The legacy enableCdpPrev field is recognized. The report never includes the original values.

1. Preserve the prior snapshot and a known-good system backup privately. Confirm which changes belong to v1 with the administrator of the machine.
2. Reconcile each service and policy against the original baseline. Check the old scheduled task, hosts markers and firewall entries separately. v1 Undo can substitute defaults for missing entries and remove rules by display-name prefix. Review those effects before deciding how to retire the old installation.
3. After the administrator has verified the prior configuration is retired, archive remaining v1 state outside its active location and review a fresh v2 Plan. Simply deleting the snapshot to pass the check loses recovery evidence.

There is no lossless automatic conversion from v1. No migration action is performed by this release.

## v2 journal

The private directory under ProgramData named GDIDie-v2 contains state.json, backup.json, active.json, a lock file and at most 30 normal audit records. Both baselines contain the original hosts bytes in base64. Treat the directory as sensitive. Do not upload it. The audit records contain only mode, version and outcome.

The journal references the snapshot digest and tracks the highest resource that may have been written. Entries are checked against a fixed order, supported types and known settings. The schema file describes the interchange format. Runtime checks in Private/State.ps1 and Private/Resources.ps1 also enforce resource order and valid baseline values. SHA-256 detects accidental corruption. It does not authenticate a writer with administrative access.

## Interrupted or incomplete operation

- Starting with v2.1.1, `-Verify` and a repeat Apply on a completed installation report `RecoveryBackup`. A failure means the backup could not be validated against the active journal. Preserve the primary state and journal privately. Verify leaves both copies untouched. If you need to undo the changes and the primary baseline is intact, use `-Undo -Confirm`.
- First inspect -Verify. A journal in Applying or Restoring state needs recovery. Use -Undo -Confirm to retry reverse-order restoration with the primary baseline. This works after a partial live test too.
- If the primary is missing or damaged, -Recover -Confirm uses the backup only when the journal and digest match. A missing or corrupt journal or two damaged copies requires manual review. Do not invent original values.
- ROLLBACK_FAILED retains recovery evidence on a resource conflict. Inspect listed resources privately. For example, a hosts edit made after Apply needs a manual merge. The tool will not replace that edit automatically. Reconcile against the known original, then retry Undo.
- After successful restoration the active snapshots are retired. A later Apply takes a fresh snapshot. Audit records, the private directory, optional restore points and the lock file remain.
- Concurrent external writers, power loss at publication or cleanup boundaries and Windows policy refresh can still require manual recovery. The exclusive file lock coordinates GDIDie writers only. Do not edit the directory while a session is active.
