<p align="center"><img src="assets/gdidie.png" width="148" height="148" alt="GDIDie fingerprint shield"></p>

# GDIDie v2.1.1

GDIDie lets you preview, apply and undo changes to Windows privacy settings. The default command checks your local configuration without making API calls.

## Official v2.1.1 release

**[Download the standalone PowerShell script](https://github.com/alohatracker/GDIDie/releases/download/v2.1.1/Suppress-GDID.ps1)** · **[Download SHA-256 checksums](https://github.com/alohatracker/GDIDie/releases/download/v2.1.1/SHA256SUMS.txt)**

Save both files in the same folder and follow the [verification steps in the release notes](https://github.com/alohatracker/GDIDie/releases/tag/v2.1.1) before running the script.

> [!WARNING]
> The v2.1.1 script is unsigned. A checksum verifies file integrity only. The [Windows 11 test](docs/Windows11.md) covered v2.1.0 and a preview of the backup check. It did not measure identifier transmission. The final v2.1.1 build has no full Windows 10 or 11 VM run.

GDIDie cannot guarantee anonymity, prevent every identifier from leaving your device or determine what an external service has stored.

## Set up Jev (optional)

GDIDie works offline without an account. For AI-assisted diagnostic triage, [create a TypeSafe key](https://console.typesafe.ai/keys) and run the wizard in a normal Windows PowerShell session under the account that will use it.

~~~powershell
.\Suppress-GDID.ps1 -SetupJev
~~~

Paste your key at the masked prompt. Leave it blank to cancel. The wizard checks access to jev-latest using the [TypeSafe model list](https://docs.typesafe.ai/api/list-models) before saving it in Windows Credential Manager. This sends an authenticated GET with no diagnostic body. It does not request an inference. Re-run setup to replace a key. A failed validation leaves the previous entry intact.

| Command | Behavior |
|---|---|
| -JevStatus | Show the active key source and whether a local key exists. No network request. |
| -TestJev | Check the active key with TypeSafe and confirm access to jev-latest. |
| -PreviewJev | Show the proposed JSON body locally. Works with Verify (default), Plan or LegacyReview. |
| -UseJev | Request one advisory classification when the report has recognized tags. |
| -RemoveJevKey | Confirm removal of only the saved Windows entry. Revoke the provider key separately if needed. |

The environment variable TYPESAFE_API_KEY overrides a saved key. Setup and removal never modify the environment. If both exist, -TestJev tests the environment key. To use the saved key, launch a shell without the variable. Setup and removal accept -WhatIf for a dry run and -Force to skip the extra replacement or removal prompt. Setup always asks for masked input. The Jev settings commands do not require administrator rights.

## Start here

Use a 64-bit Windows shell. Keep the contents of the source folder together, or use the standalone build. Review the source and release checksum before elevation. A fresh Plan can run without elevation when Windows allows the required reads.

~~~powershell
.\Suppress-GDID.ps1 -LegacyReview
.\Suppress-GDID.ps1 -Plan -Json
.\Suppress-GDID.ps1 -Apply -WhatIf
~~~

If v1 was installed, read [the transition guide](docs/Recovery.md) first. The v2 commands refuse to start a fresh transaction while they detect v1 state, its startup task or its hosts markers. v1 Undo may guess defaults for unrecorded services. Preserve evidence and reconcile the prior configuration with a known baseline.

## Commands

| Command | What it does |
|---|---|
| -LegacyReview | Reports coverage of known v1 service and policy values. Never imports guessed defaults. |
| -Plan | Reads current configuration and lists proposed changes. An existing session takes priority. |
| -Verify | Checks current settings and the recovery backup against the active baseline and journal. No network probes. |
| -Apply -Confirm | Writes a verified snapshot before changing settings. Repeating the same request verifies the existing installation. |
| -Test -Confirm | Runs a temporary journaled test with two hosts entries and one firewall rule. Contacts activity.windows.com and aad.cs.dds.microsoft.com for before, after and restored TCP measurements. |
| -Undo -Confirm | Restores recorded changes from the primary baseline in reverse order. |
| -Recover -Confirm | Uses the backup with the original journal digest if the primary copy is unusable. |

Among these Windows operations, only Plan and LegacyReview can run without elevation. The default is Verify. All mutating modes honor WhatIf and Confirm. Use Plan for a resource list. Apply accepts -RestorePoint to request an additional Windows restore point before starting. An unsupported cmdlet, warning or failure cancels that operation. Only use the switch on systems that support it.

**Recovery privacy.** Both baseline files include a recoverable copy of the original hosts file, which can contain private names and addresses. Keep them local. If `RecoveryBackup` fails, preserve the primary state and journal. See the [recovery guide](docs/Recovery.md). Verify does not repair or replace either copy.

- No scheduled task is created. The old -NoPersist switch remains accepted. Service startup configuration changes take effect on restart. Running services are left alone.
- Apply configures CDPSvc, CDPUserSvc, DoSvc, DiagTrack and dmwappushservice startup, the hosts names in Private/Defaults.ps1, three service-specific firewall rules and four Windows activity policies. Windows Update delivery, device sync, notifications, troubleshooting and managed policy compliance may be affected.
- -IncludeLoginLive is an explicit option for Plan and Apply. It can break Microsoft sign-in and Store access.
- Configuration checks do not measure service runtime, effective network policy or actual transfer of a particular identifier. A closed port does not establish why traffic stopped. Test reports inconclusive if the initial or restored connection cannot be established.
- -Json produces a JSON report. -PassThru returns its object in a PowerShell session. -ExportReport creates a new local JSON file and refuses to overwrite. -Verbose provides stage details. To call without script exit codes, import GDIDie.psd1 and use Invoke-GDIDie -Mode Verify.

| Exit | Result |
|---|---|
| 0 | PASS |
| 1 | FAIL |
| 2 | ERROR |
| 3 | INCONCLUSIVE |
| 4 | SKIPPED |
| 5 | ROLLBACK_FAILED |

## Optional Jev advice

Setup and TestJev send authenticated requests. Analysis is optional. [TypeSafe's retention policy](https://help.typesafe.ai/articles/5974925716-how-is-submitted-data-used-or-retained) gives no fixed standard retention period. Confirm [zero data retention](https://help.typesafe.ai/articles/9520184411) in your organization before relying on it.

[TypeSafe Jev](https://docs.typesafe.ai/api/system-one) is off by default. A configured TYPESAFE_API_KEY alone never opts you in. Only -UseJev requests external analysis. A request may incur provider charges. HTTPS reveals ordinary connection metadata, including the caller's source IP, to the provider.

~~~powershell
Import-Module .\GDIDie.psd1
# Inspect the JSON request locally, without reading a key or contacting TypeSafe
Get-GdidAdvice -Text 'Rollback failed after a state error' -PreviewJev
# Opt into a single analysis of those tags
Get-GdidAdvice -Text 'Rollback failed after a state error' -UseJev
~~~

The extractor only emits predefined signal names such as rollback and state. Requests include those tags, product name, model alias and fixed questions. No raw issue body, log, computer name, username, registry data, path, file, hardware identifier or original diagnostic text is included. Authentication uses a bearer header to api.typesafe.ai with redirects disabled. Never put the key in an argument, report or repository.

The classifier suggests category and priority with separate confidence values. Tags discard context, including negations. Every result requires human review. Advice runs after local work and cannot change the transaction or exit status. Missing credentials, no signals, timeouts and invalid responses are handled separately. Allow up to 15 seconds for the provider call.

For opt-in GitHub issue triage, a maintainer can configure the TYPESAFE_API_KEY Actions secret and manually run Optional Jev issue triage on the default branch with an issue number and consent. It only writes a recommendation to the job summary. No comments or labels are posted. No external service runs on pull requests.

## Tests and packaging

~~~powershell
.\Tests\Run-Tests.ps1
.\Tests\Smoke-Test.ps1
Invoke-Pester -Path .\Tests\*.Tests.ps1
.\Tools\Build.ps1 -Destination .\GDIDie-standalone.ps1
~~~

Run tests in a separate PowerShell process with Pester 5. The suite replaces the Windows adapter with in-memory resources, writes real journals in a unique temp directory and mocks TypeSafe. The Windows integration test saves and removes a synthetic credential under a unique test name. The separate Tests/Live-Jev.ps1 -UseJev command sends one synthetic inference request. CI never runs it. Build accepts an optional -SigningThumbprint for an existing trusted code-signing certificate and returns SHA-256. A checksum detects corruption but does not authenticate a publisher.

See [recovery and migration](docs/Recovery.md), [test matrix](docs/Validation.md), [security boundaries](SECURITY.md) and [changes](CHANGELOG.md). SECURITY-AUDIT.md describes the historical v1.2 implementation. The optional DNS list and Pi-hole helper are separate v1 artifacts outside this transaction. DNS-over-HTTPS can use TCP 443, as described in [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html#section-8.1).

## Credits

Original research and mitigation discussions include [gdid-reversal](https://github.com/SmtimesIWndr/gdid-reversal) and [no-gdid](https://github.com/Korben00/no-gdid). These references do not independently establish the effectiveness of this release.

[MIT License](LICENSE)
