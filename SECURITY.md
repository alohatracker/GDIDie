# Security boundaries

GDIDie runs local settings changes with administrative privileges. Review the source, use a trusted installation directory, and keep the directory and script inaccessible to untrusted writers. Prefer a release signed with a trusted organizational certificate. Do not modify managed settings without authorization.

The threat model covers accidental loss of prior settings, concurrent runs, input corruption and unintended API disclosure. The tool checks state directory permissions, known registry keys, resource ownership markers and journal digests. It is not designed to defend against malicious administrators, a compromised operating system, or replacement of the executing script. Windows policy or subsequent updates may change settings. Network measurements cannot prove that any particular information never leaves the system.

Jev is an optional external advisory provider. No model result authorizes a system action. All generated classifications should be reviewed by a human. Keep API keys outside source, fixtures, exported diagnostics and logs.

The wizard stores a Windows generic credential named GDIDie/TypeSafe/Jev for the current user on this computer. [Windows credential persistence](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw) is scoped to this machine. Other processes running as the same user can access generic credentials. The client must briefly materialize the bearer token in memory to authenticate. Do not run untrusted code in that account or enable request tracing while using real credentials.

The model check uses GET /v1/models. Classification uses POST /v1/systemone. Both use HTTPS to api.typesafe.ai with redirects disabled. Neither request runs automatically on startup. Preview shows the classification body without authentication headers. Removal deletes the local credential only. If a key may have leaked, revoke it at TypeSafe and replace any environment or CI copies.

Report sensitive issues privately to the repository owner. Share a minimal synthetic reproduction and release version. Do not publish credentials, raw state, hosts files, complete logs or identifiers.
