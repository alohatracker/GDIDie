# Security boundaries

GDIDie runs local settings changes with administrative privileges. Review the source, use a trusted installation directory, and keep the directory and script inaccessible to untrusted writers. Prefer a release signed with a trusted organizational certificate. Do not modify managed settings without authorization.

The threat model covers accidental loss of prior settings, concurrent runs, input corruption and unintended API disclosure. The tool checks state directory permissions, known registry keys, resource ownership markers and journal digests. It is not designed to defend against malicious administrators, a compromised operating system, or replacement of the executing script. Windows policy or subsequent updates may change settings. Network measurements cannot prove that any particular information never leaves the system.

Jev is an optional external advisory provider. No model result authorizes a system action. All generated classifications should be reviewed by a human. Keep API keys outside source, fixtures, exported diagnostics and logs.

Report sensitive issues privately to the repository owner. Share a minimal synthetic reproduction and release version. Do not publish credentials, raw state, hosts files, complete logs or identifiers.
