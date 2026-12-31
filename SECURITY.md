# Security

Only run reviewed manifests and trusted executables; JSON manifests are executable intent, not untrusted input. Child processes run with your privileges. Version 2 and 3 children receive a small environment allowlist plus the names in `env_passthrough`; version 1 children inherit everything. The allowlist reduces accidental exposure only: a child can still read any file you can read. Avoid sensitive environments and access tokens. Use an isolated test directory with a clean build and trusted filesystem.

The tool is designed to detect accidental evidence corruption, unexpected jobs and malformed results; it cannot protect against a malicious writer who edits all hashes and evidence, manipulates the underlying tests, or changes the build and rewrites the pins to match. Pins detect changes only in the launched executable and the declared provenance files, and for version 3 in the Git work tree, at the moments they are checked. Version 1 results are UNPINNED and non-authoritative. Descendants that outlive a normally exiting child are not stopped and can write later. Do not treat a report as a signed proof or certification.

## Same principal

PassPact, the tests and the code under test run as one operating system user. A coding agent with a shell or write access under that user can rewrite the run directory, the hashes, `passpact.py` itself or the local Git history. Against such a writer a local PASS proves nothing. For a decision that must hold, run the gate where the author of the change has no write access, with a PassPact copy, a `--base-sha` and an interpreter that you chose, not the change.

- The base policy comes only from the commit given as `--base-sha`. The value must come from a trusted source, for example the pull request event, never from the change itself.
- The test contract covers the declared `protected_paths` and well-known runner configuration files. A helper that is not declared can be weakened without a violation.
- Code under test shares a process with the test runner and can forge a consistent result. Node-ID parity detects missing, skipped and failed tests, not hostile code.
- PassPact runs `git` from your PATH with your repository's configuration. Do not use it on a repository whose `.git` directory came from someone you do not trust.

## MCP server and shell access

The optional MCP server cannot run a job, write a file or take a path from the client; the operator fixes the repository, run and base commit at start. It returns no log content, but reports can contain absolute paths and names.

These limits apply to the MCP connection only. If the same agent also has a shell or file tools, it can do everything described under "Same principal", and the read-only server does not reduce that.

## CI

A pull request can change the tests, the workflow and the gate itself. Give the job a read-only token and no secrets, and do not use `pull_request_target` to run code from a pull request. The included workflow runs this repository's own tests; it is not a ready-made gate for other repositories.

## Reporting

Do not share raw stdout/stderr, context or result files until you check for secrets/personal data and proprietary material. For suspected vulnerabilities, use GitHub private vulnerability reporting (Security → Report a vulnerability) when enabled on the PassPact repository. Do not post exploit details, raw evidence, credentials, or personal data in public issues.
