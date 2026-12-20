# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions are permanent: a filename uploaded to PyPI cannot be replaced or
reused, so every entry below corresponds to a distinct released artefact.

## [Unreleased]

Nothing yet.

## [0.1.5] - 2026-12-20

Security fixes from the 2026-12-19 diff review (7 findings, all fixed).
No audit semantics changed; scores from earlier versions stay comparable.

### Fixed

- `--diff` output is scrubbed before it reaches stdout, and an inconclusive
  diff now fails CI instead of passing silently.
- Baseline copies are scrubbed, and the vectors lock is verified
  fail-closed: a tampered or unverifiable lock stops the run.
- Adapter names are validated and glob-escaped before use, so a crafted
  name cannot reach outside the baseline directory.
- A degraded known-secrets load now raises a visible `RuntimeWarning`
  instead of silently weakening the scrub.
- Non-dict JSON in a diff input is skipped with a warning instead of
  crashing; a diff with no common engine returns exit code 2.

## [0.1.4] - 2026-12-07

Documentation and release hygiene for the 0.1.2–0.1.4 changes. No audit
semantics changed in this release.

### Added

- `SECURITY.md` — supported versions, a private reporting channel, and an
  explicit scope: a low score is a finding about the *engine under test*, not
  about the auditor; the synthetic literals and `<redacted:...>` markers are
  expected. Plaintext from the vector set in a report, a committed file, or
  stdout is in scope.
- README (English and 简体中文) — document `--vectors positives|traps`,
  the three-value exit code, `--diff`, the vector lock and its cross-machine
  limit, and the new `diff.py` / `known_secrets.py` / `vectors.py` modules.

### Changed

- Version bumped 0.1.1 → 0.1.4; `docs/RELEASING.md` examples no longer pin a
  specific historical version.

### Notes

- Full suite: 177 passed.

## [0.1.3] - 2026-12-07

### Added

- `--diff BEFORE AFTER` and `report/diff.py` — compare two result directories
  **vector by vector** instead of comparing aggregate F1. Four states per
  vector (masked / leak / error / missing): a regression is counted even when
  the net F1 goes up, because "five fixed and two broken" is still two new
  exposures. Unknown state is preserved so a downgraded mode cannot silently
  turn "not in failures" into "passed".
- `scripts/update_baseline.py` — refresh the committed baseline from a run.
  A skipped engine never overwrites a real measurement already in the
  baseline: doing so would exclude that engine from every future diff.
- `tests/test_diff.py` (16 tests).

### Changed

- All ten baselines regenerated from one run (`scripts/_rerun_all.py`). The
  archived `0.1.1/` snapshot is available for `redact-audit --diff
  redact_audit/data/baseline/0.1.1 redact_audit/data/baseline`.

### Fixed

- No way to see whether a rule change fixed three vectors and broke two:
  aggregate scores hid it.

## [0.1.2] - 2026-12-07

Audit correctness: stop leaking secrets through the auditor's own output, and
give failure a single, explicit definition shared by the report and the CLI.

### Added

- `report/known_secrets.py` — shape rules alone cannot catch a literal whose
  length falls below the minimum or whose shape is unusual, so report text is
  also scrubbed against the known vector literals (≥12 chars). Degrades
  silently: a reporting failure must never abort an audit.
- `redact_audit/data/vectors.lock.json` + `scripts/gen_lock.py` — canonical
  (line-ending-independent) sha256 of the generated vector set, verified after
  generation. `python scripts/gen_lock.py --check` verifies in CI without
  generating.
- `redact_audit/data/baseline/0.1.1/` — archived 0.1.1 numbers, re-scrubbed
  under the current rules, for vector-level regression comparison.
- `tests/test_sanitize.py`, `tests/test_vectors_lock.py`,
  `tests/test_exit_codes.py`.

### Changed

- `report/sanitize.py`: 21 → 26 shape rules. SendGrid now matches a single
  segment; added Twilio, JWT, webhook, email, UnionPay and long-secret forms.
  UnionPay runs **before** the 16-digit card rule (otherwise the card rule
  consumes 16 of the 19 digits and the remainder leaks).
- `scorers/detect.py`: errored vectors are excluded from P/R/F1 and counted
  separately as `errored`; `coverage = evaluated / total` with a single
  `COVERAGE_MIN = 0.95` shared by the report and the CLI. Two definitions of
  the threshold would eventually disagree.
- CLI exit codes: `0` clean or skipped — "I did not install it" is not a
  defect, otherwise the cheapest way to make CI green is to install a
  dependency; `1` hard failure (integrity leak, fragmentation failure, silent
  failure, control failure, coverage below threshold); `2` usage error.
- `--vectors` is now wired through (`all` / `positives` / `traps` / an existing
  directory) and only changes the detect denominator.
- `--json` output passes through `scrub()` before reaching stdout.
- `report/compare.py`: coverage column first (before precision), because F1
  describes only the vectors that were actually evaluated.
- `report/__init__.py`: `None` renders as "未测" instead of the literal
  `None`; "0/0" is no longer reported as a pass; the category recall table
  gained a crash column.
- `pyproject.toml`: `setuptools>=77` (measured: 76.1.0 fails on PEP 639
  `project.license` as a string, 77.0.1 builds).
- `gen_vectors.py` writes LF explicitly and `.gitattributes` pins LF, so the
  committed lock does not drift with the platform's newline convention.

### Fixed

- `--json > result.json` wrote plaintext credentials into terminal and CI
  logs; the regular report path was scrubbed, the JSON path was not.
- `--vectors traps` was a no-op — the flag was declared but never passed down.
- An engine error was double-counted as both FN and FP, making a broken engine
  look worse than a merely inaccurate one.
- `db-url` masking also swallowed the username (`postgres://:<redacted…>`);
  the user is now preserved for diagnosis.
- Reports showed literal `None`, and files ended without a newline.

## [0.1.1] - 2026-12-03

A release-infrastructure release. The audit contract itself — `--list`,
`--compare`, `--version`, the adapter modes, the vector set, the baseline
scores — is unchanged, which is why this is a patch and not a minor bump.
Everything here exists because the 0.1.0 upload was done by hand from a prose
checklist, and prose is skippable: 0.1.0 shipped without the TestPyPI
rehearsal that would have caught its packaging bug.

### Added

- `scripts/pypi_rehearse.py` — the release checklist as one command. Patches
  the version, builds, runs `twine check`, installs the wheel into a throwaway
  venv, exercises `--list` / `--compare` / `--version` with content assertions
  (not just exit codes), optionally uploads to TestPyPI and reinstalls from
  there. Restores `pyproject.toml` byte-for-byte in a `finally` block and
  re-verifies the sha256.
- `scripts/pypi_login.py` — stores a PyPI token in the OS credential store
  under the exact keys `twine` looks up, so a release needs no token in a
  file, an environment variable, or the shell history. Supports `--check` and
  `--forget`; reads the value back after writing to catch silent truncation.
- `--index {testpypi,pypi}` on `pypi_login.py` (default `testpypi`, so the
  previous invocation is unchanged). Without it there was no way to store a
  pypi.org token at all, and therefore no way to release without exporting
  `TWINE_PASSWORD`.
- `tests/test_pypi_login.py` (22 tests), `tests/test_credentials.py` (8),
  `tests/test_rehearse_retry.py` (4), `tests/test_version.py` (7).
- `dev` extra now carries `twine` and `keyring`, so the release tooling is
  installed by `pip install -e ".[dev]"` rather than by hand.

### Changed

- `__version__` resolves at import time instead of being a literal: from
  `pyproject.toml` in a source tree, from installed metadata in a wheel, and
  `0+unknown` if neither is readable. A version string is not worth an
  `ImportError`.
- `docs/RELEASING.md` step 0 now installs and checks both credentials; the
  `export TWINE_PASSWORD="$(cat ...)"` recipe is gone in favour of the
  credential store. The environment variable still works and still takes
  precedence, so CI can inject a secret.
- `pypi_rehearse.py` validates credentials *before* touching
  `pyproject.toml`, so a missing token leaves the tree byte-identical instead
  of failing after a two-minute build.
- `pypi_rehearse.py` retries the `pip install` rather than trying to predict
  when TestPyPI's index has caught up. `wait_for_index` remains as a cheap
  fast path and its timeout is deliberately not an error.

### Fixed

- The version lived in two places: `pyproject.toml` had `[project] version`
  and `redact_audit/__init__.py` hardcoded `__version__ = '0.1.0'`. The build
  read one and `--version` read the other, so nothing looked wrong until a
  rehearsal changed one of them and the CLI kept reporting the old number.
- A missing token was reported on the last line of a rehearsal, after the
  build and the venv install had already run.
- Rehearsals of `0.1.1rc2` through `rc4` failed at the reinstall step with
  `Could not find a version that satisfies the requirement` even though the
  upload had succeeded. Two independent delays stack up: TestPyPI rebuilds its
  simple index asynchronously, and the index page pip sees may come from a
  different CDN edge than the one just queried. Adding `--no-cache-dir`
  appeared to fix it, but the control run without the flag passed too — what
  helped was time. The flag is still passed, for the unrelated reason that a
  rehearsal must not reuse a cached wheel.
- `pypi_login.py` accepted a token minted for the other index. Tokens are
  macaroons whose caveat names the issuing site, so `_store` now refuses a
  mismatch instead of storing it and letting the upload fail with a 403. The
  caveat is undocumented and may change, so the check only ever refuses; an
  unreadable token is stored with a warning. `--check` applies the same test
  to `TWINE_PASSWORD`, because `twine` itself does not distinguish the two
  sites and would happily use a TestPyPI token against pypi.org.
- `test_rehearsal_script_patches_and_restores` hardcoded `0.1.0` as the
  version to restore, so every bump failed it — and the obvious fix, editing
  the assertion to the new number, turns the test into "the number I just
  typed is the number I just typed". It now reads the real version and still
  proves byte-exact reversibility.

### Notes

- Test count 64 → 105 (72 passed, 3 skipped without the `mitm` extra; CI
  installs it and fails on any skip). The three skips are whole modules, so
  they cover 33 tests that did not run.
- `0.1.1rc1` through `0.1.1rc5` were TestPyPI rehearsals and are permanently
  spent on that index. They were never published to PyPI.

## [0.1.0] - 2026-12-01

First public release.

### Added

- Six test families over an audited redaction gateway: detection accuracy,
  integrity, round-trip, chunk safety (`SPG-FRAG-1`), placeholder-rewrite
  resilience (`SPG-REHYDRATE-1`), and upstream leakage (`EGRESS-1`).
- Three adapter modes — `cosy` (offline pure function over the
  CosyRedactGateway rule set), `mitm`, and `mitmproxy` — behind one CLI.
- A synthetic credential vector set with per-engine baselines, so a score
  change is visible as a diff rather than as an opinion.
- The "not tested is not failed" rule: an engine that could not run is
  reported as untested rather than scored zero.

[Unreleased]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jwcy-jy/redact-audit/releases/tag/v0.1.0
