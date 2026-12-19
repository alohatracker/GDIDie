# Changes

## 2.1.0

- Added optional masked Jev setup, model access testing, offline status and removal using per-user Windows Credential Manager storage.
- Kept TYPESAFE_API_KEY precedence for automation. Added offline request previews and an opt-in setup hint for missing keys.
- Added isolated credential tests and a fingerprint shield logo. The v2 state format and recovery procedure remain unchanged.

## 2.0.0 release candidate

- Split the command wrapper, module, Windows adapter, transaction journal, legacy review and optional TypeSafe analysis.
- Added reversible writes, byte-preserving hosts snapshots, checked backup recovery, exact firewall rule identities, conflict reporting, lock coordination and bounded audit records.
- Added structured results, dry runs, opt-in reports, confirmation, explicit network-test outcomes and optional restore points.
- Added local signal extraction, optional Jev classification and manually authorized read-only GitHub issue triage.
- Added fixture-based fault injection, adapter tests, a two-shell CI matrix and standalone packaging with optional signing.
- Breaking changes include manual startup behavior, no privileged scheduled task, no forced service stops, new state format, and no implicit restoration from legacy defaults. See docs/Recovery.md.
