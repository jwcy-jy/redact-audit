# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions are permanent: a filename uploaded to PyPI cannot be replaced or
reused, so every entry below corresponds to a distinct released artefact.

## [Unreleased]

Nothing yet.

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

[Unreleased]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/jwcy-jy/redact-audit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jwcy-jy/redact-audit/releases/tag/v0.1.0
