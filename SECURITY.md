# Security Policy

## Supported versions

`redact-audit` is a pre-1.0 tool. Only the latest published version receives
fixes. Because [a published filename can never be replaced](docs/RELEASING.md),
a fix always ships as a new version number — there is no "patch in place".

| Version | Supported |
|---|---|
| 0.1.4 (latest) | ✅ |
| < 0.1.4 | ❌ — upgrade; see [CHANGELOG.md](CHANGELOG.md) for what changed |

## Reporting a vulnerability

Please report privately rather than opening a public issue, so that a fix can
be prepared before details are public. Include:

- the version (`redact-audit --version`) and install method (wheel / source tree)
- the affected component (an adapter, the report writer, the vector generator, the release scripts)
- a minimal reproduction: command, input, observed output, expected output
- impact: what leaks, what is corrupted, or what gate can be bypassed

Use the repository's private vulnerability reporting channel (GitHub
*Security* → *Report a vulnerability*) on
<https://github.com/jwcy-jy/redact-audit>. If that is unavailable, contact the
maintainer privately through the project's distribution channel rather than
filing a public issue with a working exploit in it.

You should get an acknowledgement within a few days. Fixes are released under a
new version number and called out in the CHANGELOG; you will be credited in the
release notes unless you prefer otherwise.

## Scope: what counts as a security issue here

This tool's whole job is to measure redaction quality, so a few things that
look alarming are expected and are **not** vulnerabilities by themselves:

- **A scored engine leaks a test secret.** Lower scores are findings about
  that *engine*, not about `redact-audit`. The leaked literals are synthetic
  (`redact_audit/_synthetic.py`) and are generated, not committed.
- **`cf-proxy` scores zero.** That is the negative control, by design — it
  proves the auditor can detect a gateway that does nothing.
- **A report contains `<redacted:...>` markers.** Those are intentional;
  plaintext secrets are scrubbed before any JSON or Markdown is written.

Things that *are* in scope:

- a plaintext secret from the vector set appearing in a committed file, a
  report, or stdout (`--json` / `--quiet` included)
- a crash or a false `0` exit code that lets a leaking engine pass a CI gate
- the vector lock failing to detect a regenerated or tampered vector set
- arbitrary file / command execution via an adapter, a vector path, or a
  release script
- private keys (e.g. the test MITM CA) written with overly permissive
  permissions

## Secret handling in this repository

Every credential literal is fictitious and is assembled at import time from
short fragments, so no contiguous secret-shaped string is committed. The
vector set is generated on first run. Reports and `--json` output pass through
`report/sanitize.py` (shape rules) and `report/known_secrets.py` (known-literal
backstop) before they reach disk or stdout. If you find a literal that slips
through either layer, that is a security issue — please report it privately.
