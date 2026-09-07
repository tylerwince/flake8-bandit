# Changelog

## 5.0.0 — unreleased

### Compatibility and migration

- Python 3.10 is now the minimum supported version. Python 3.10 through 3.14
  are covered by CI; Python 3.6 through 3.9 are no longer supported.
- Bandit 1.7.9 or newer and Flake8 5.0.0 or newer are required. TOML support
  is installed with the plugin, including the parser needed on Python 3.10.
- Packaging now uses `pyproject.toml`. Replace `python setup.py ...` commands
  with `python -m pip install .` or `python -m build` as appropriate.
- Bandit `# nosec` comments are now honored, including selective rule IDs.
  Existing comments that previously had no effect can suppress findings after
  upgrading. Audit these suppressions before accepting a smaller finding count.
- `.bandit` remains an INI file with a `[bandit]` section. Use its `configfile`
  option to load YAML or `[tool.bandit]` from TOML; a YAML document named
  `.bandit` is not an INI configuration. Missing or unreadable referenced files
  and configuration syntax errors produce warnings and fall back to defaults.
  This does not validate every possible YAML/TOML value. Having no `.bandit`
  file remains valid and silently uses defaults.
- Security findings still use `S` codes. Existing Flake8 `select`, `ignore`,
  `per-file-ignores`, and `# noqa: S...` configuration can remain unchanged.
  The available rules continue to depend on the installed Bandit version.

### Fixes and behavior

- Parse `.bandit` without relying on Flake8's private configuration loader.
- Support Bandit YAML/TOML settings through `configfile`, and accept `B` or `S`
  prefixes for selected and skipped checks.
- Correct target and exclusion matching, including project-root targets such
  as `targets = .` and paths resolved relative to the project configuration.
- Honor blanket and selective `# nosec` comments while preserving normal
  Flake8 `# noqa` behavior.
- Preserve source encoding when supplying bytes to Bandit, so non-UTF-8 files
  and stdin do not lose encoding-sensitive security findings.
- Provide focused plugin and Flake8 integration tests instead of relying on
  a fixed total of findings in copied upstream Bandit fixtures.

### Release verification

- Tag releases run the same Python matrix, dependency-floor tests, package
  build, and metadata checks as ordinary CI.
- Wheel and source distributions are installed in fresh Python 3.10 and 3.14
  environments without pytest before publication.
- The tag must match both distribution versions. Publishing downloads those
  verified artifacts by immutable ID; it does not rebuild them.
- PyPI publishing uses a separate, protected Trusted Publishing job. Duplicate
  uploads fail rather than being silently skipped. External publisher and
  environment configuration must be completed before the first release.

See [the release checklist](docs/RELEASING.md) before publishing.
