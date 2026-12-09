# Security policy

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub instead: the repo's **Security** tab → **Report a vulnerability**, or [this link](https://github.com/dbgalz11/vnethawk/security/advisories/new).

Include what you ran, what happened, and what you expected. Don't include real tenant data: a snapshot from the [demo tenant](examples/demo/) or a `--redact` report is enough to show most problems.

This is a one-person project, so replies may take a few days.

## Supported versions

VNetHawk is pre-alpha. Fixes go into `main` and the next release; older releases aren't patched.

## What counts

Anything that breaks one of these promises:

- **Read-only.** VNetHawk never creates, changes or deletes anything in Azure.
- **The token stays in memory.** It's never written to disk, printed, or sent anywhere except `management.azure.com`.
- **The report is inert.** Azure resource names can't inject script or HTML into `report.html`, and opening a report never contacts anything.
- **`--redact` hides names.** A redacted report doesn't reveal the names or IDs it replaced.
- **The published image is what CI built.** Release images on ghcr.io are signed with cosign and carry an SBOM and provenance.
