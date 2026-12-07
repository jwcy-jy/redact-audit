# Releasing

Everything here is about one property of PyPI that surprises people the first
time: **a published file can never be replaced.**

If you are reading this after a failed upload, skip to
[When you must change something already published](#when-you-must-change-something-already-published).

---

## Distribution filenames are immutable

From the [PyPI troubleshooting docs](https://docs.pypi.org/publishing/troubleshooting/):

> A distribution filename on PyPI consists of the combination of **project name,
> version number, and distribution type**. This ensures that a given distribution
> for a given release for a given project will always resolve to the same file,
> and **cannot be surreptitiously changed** one day by the project's maintainer
> or a malicious party (**it can only be removed**).
>
> PyPI does not allow for a filename to be reused, **even once a project has been
> deleted and recreated**.

Three consequences that are easy to get wrong:

1. **`redact_audit-0.1.0-py3-none-any.whl` is a one-shot slot.** Upload it once,
   and that exact filename is spent forever — for this project name, on this
   index.
2. **Deleting does not free the slot.** Deleting a release removes the files from
   the index, but the filename stays burned. You cannot delete and re-upload a
   fixed build under the same version.
3. **This is not an account or permission problem.** No amount of credentials,
   tokens, or "trusted publisher" configuration changes it. If you get
   `File already exists`, the answer is a new version number, not a new login.

The three upload errors you will actually see, and what each means:

| Error | Meaning |
|---|---|
| `File already exists` | The filename was used and the file is still there. |
| `File already exists (and has been deleted)` | The filename was used, the file was deleted, the slot is still spent. |
| `Content differs from previously-uploaded file` | Same filename, different bytes. PyPI refuses even if you "fixed" the build. |

---

## Yank vs delete

Neither one edits a file. They only change what installers will resolve.

| | Yank | Delete |
|---|---|---|
| Reversible | Yes (un-yank) | **No — permanent and irreversible, without exception** |
| File still downloadable | Yes, by exact pin | No |
| Filename reusable | No | **No** |
| Normal `pip install` sees it | No (skipped) | No |
| `pip install pkg==X` | **Yes** — still installs it | No |

Yank is the [PEP 592](https://peps.python.org/pep-0592/) mechanism, and PyPI
supports **whole-version yanks only** — you cannot yank one wheel out of a
release that also has an sdist.

- Yank: `https://pypi.org/manage/project/redact-audit/releases/` → pick the
  version → *Options* → *Yank*. Write a reason; it is shown to users.
- Delete: same page, but read the confirmation text first. PyPI's own docs are
  explicit that deletion is permanent and that **deleted files cannot be
  re-uploaded**, and that even PyPI administrators cannot restore them.

Rule of thumb: **yank when the release is wrong, delete only when the release is
dangerous** (e.g. it shipped a credential). If you delete, you still need a new
version number to publish a replacement.

---

## When you must change something already published

There is exactly one option: **publish a new version.**

This includes changes that feel cosmetic:

- A typo in `README.md`. The PyPI project description is rendered from the
  **metadata of the most recently uploaded version**, not from a separately
  editable field. Editing the file in your repo changes nothing until you upload.
- A wrong `Homepage` URL in `[project.urls]`.
- A dependency bound that was too loose.

That is why the release checklist below runs `twine check` and a TestPyPI
dry-run *before* the real upload: the real upload is the last reversible step.

---

## Release checklist

> **The checklist is executable.** `scripts/pypi_rehearse.py` performs steps 2–5
> (build → `twine check` → clean-venv install → CLI smoke → optional TestPyPI
> upload and reinstall) and restores `pyproject.toml` byte-for-byte afterwards.
> Use it instead of transcribing commands by hand — the v0.1.0 release skipped
> the TestPyPI rehearsal precisely because it was prose, and prose is skippable.

Run from a clean tree. `dist/` must not contain leftovers from a previous
version — a stale wheel with the old version number will upload happily and
leave you with two versions on the index.

```bash
# 0. One-time: dependencies and credentials.
pip install build twine keyring

#    Store each site's token once. Both go into the OS credential store under
#    the key twine looks up, so no token ever lands in a file, an env var, or
#    a shell history. --index defaults to testpypi, so the short form still
#    means "TestPyPI".
python scripts/pypi_login.py --index testpypi
python scripts/pypi_login.py --index pypi

#    Confirm both are readable before you need them.
python scripts/pypi_login.py --index testpypi --check
python scripts/pypi_login.py --index pypi --check

# 1. Bump the version in pyproject.toml, move the [Unreleased] entries in
#    CHANGELOG.md under the new number, and make sure the working tree is
#    what you want to publish.
git status --short

# 2-5. Build, metadata gate, dry run on TestPyPI, reinstall from TestPyPI.
#      One command. Refuses a non-prerelease version unless --allow-plain.
#      Credentials come from the keyring automatically — nothing to export.
python scripts/pypi_rehearse.py --version 0.1.5rc1 --upload   # example: rehearse with a pre-release of the NEXT version

# 6. Only now, the real thing. Reads the pypi entry from the keyring.
twine upload dist/*
git tag "v<version>"
git push --tags
```

If you would rather not use the credential store, `TWINE_USERNAME` /
`TWINE_PASSWORD` still take precedence — the scripts read the environment
first and only fall back to the keyring. Prefer the keyring: environment
variables leak into process listings and CI logs.

The script's stages, if you need to run them by hand:

```bash
rm -rf dist build ./*.egg-info
python -m build
twine check dist/*                     # metadata gate
twine upload --repository testpypi dist/*

python -m venv "$TEMP/ra-verify"
"$TEMP/ra-verify/bin/pip" install \
  --index-url https://test.pypi.org/simple/ \
  --extra-index-url https://pypi.org/simple/ \
  redact-audit==<version>
"$TEMP/ra-verify/bin/redact-audit" --list
"$TEMP/ra-verify/bin/redact-audit" --compare
```

Notes on the steps that have bitten us:

- **The version lives in exactly one place.** `redact_audit/__init__.py` used to
  hardcode `__version__ = '0.1.0'` alongside `pyproject.toml`'s
  `[project] version`. The build used the former, `--version` used the latter,
  and nothing noticed until a rehearsal changed one of them. It now reads
  `pyproject.toml` from the source tree and the installed metadata from a wheel;
  `tests/test_version.py` fails if the two ever diverge again.
- **Step 4 uses TestPyPI credentials, which are not your PyPI credentials.**
  Register separately at `https://test.pypi.org/account/register/`. A token from
  one service will not authenticate against the other. (TestPyPI does not
  require 2FA to create a token; pypi.org does.) `pypi_login.py` stores each
  under its own keyring service name, so both can coexist; it refuses to store a
  token whose embedded caveat names the other site, which catches the common
  "copied the wrong one" mistake before upload.
- **TestPyPI is immutable in exactly the same way.** A rehearsal that uploads
  `0.1.0` spends the `0.1.0` slot on TestPyPI too — the second rehearsal then
  needs a different number, and you cannot reuse the first. So rehearse with a
  pre-release identifier (`0.1.0rc1`, `0.1.0.dev1`) and reserve the plain
  `0.1.0` for the real upload. This is the one place where the dry run is not
  actually free, and it is easy to burn a slot before noticing.
- **Step 5 must run `--compare`.** The core package has zero Python
  dependencies, and `--compare` reads only JSON — it must work in a venv where
  `pip list` shows nothing but `pip` and `redact-audit`. This exact case broke
  in v0.1.0 because a module-level import of the MITM stack pulled in
  `cryptography`. TestPyPI exists to catch that before the irreversible step.
- **`--extra-index-url https://pypi.org/simple/` is required** even though the
  package has no dependencies: `pip` still resolves `pip`-level build
  requirements, and TestPyPI does not mirror them.
- **Prefer the credential store over `TWINE_PASSWORD`.** A token passed in the
  environment lands in the process list and in CI logs; `keyring` keeps it in
  the OS credential store, encrypted per user account. Both scripts read the
  environment first (so CI can still inject a secret) and fall back to the
  keyring. Never pass a token as a CLI argument — that lands in shell history.
  `pypi_login.py --check` applies the same site check to the environment
  variable: a TestPyPI token left in `TWINE_PASSWORD` makes `--index pypi
  --check` fail with exit code 2 instead of reporting a green light, because
  `twine` itself does not distinguish the two and would use it against pypi.org.

---

## What cannot be fixed after upload

Keep this list next to the checklist. Every item is metadata that ships inside
the distribution:

- `name` (permanently binds the project name to this account)
- `version`
- `description` / `readme` rendering
- `license` and `license-files`
- `requires-python`
- `classifiers`, `keywords`
- `[project.urls]`
- `[project.optional-dependencies]` — the extra names and their bounds
- anything under `[tool.setuptools.package-data]` (i.e. what actually made it
  into the wheel)

If any of these is wrong, the fix is `0.1.1`, not an edit.
