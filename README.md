# flake8-bandit

[![CI](https://github.com/tylerwince/flake8-bandit/actions/workflows/ci.yaml/badge.svg)](https://github.com/tylerwince/flake8-bandit/actions/workflows/ci.yaml)
[![PyPI](https://img.shields.io/pypi/v/flake8-bandit.svg)](https://pypi.org/project/flake8-bandit/)
[![Python](https://img.shields.io/pypi/pyversions/flake8-bandit.svg)](https://pypi.org/project/flake8-bandit/)

Run [Bandit](https://github.com/PyCQA/bandit) security checks as part of
[Flake8](https://flake8.pycqa.org/).

## Installation

```console
python -m pip install flake8-bandit
```

flake8-bandit supports Python 3.10 through 3.14. After installation, Flake8
automatically discovers the plugin:

```console
flake8 .
```

Bandit's `B` rule prefix is reported as `S` to avoid a collision with
flake8-bugbear. For example, Bandit rule `B101` is reported as `S101`.

## Configuration

flake8-bandit reads Bandit's standard `.bandit` file in the current working
directory. The
`tests`, `skips`, `targets`, and `exclude` options are supported:

```ini
[bandit]
exclude = tests, scripts
tests = B101,B102
skips = B601
```

Both Bandit `B` codes and flake8-bandit `S` codes are accepted in `tests` and
`skips`.

Paths are relative to the directory containing `.bandit`. Use `targets = .`
to include the whole project; directory paths and glob patterns are supported.

Bandit also supports YAML and `pyproject.toml` configuration. Point to either
format from `.bandit` with `configfile`:

```ini
[bandit]
configfile = pyproject.toml
```

```toml
[tool.bandit]
exclude_dirs = ["tests"]
skips = ["B101"]
```

Flake8 itself does not natively load configuration from `pyproject.toml`; keep
Flake8 options in `.flake8`, `setup.cfg`, or `tox.ini`.

## Suppressions

Normal Flake8 `# noqa` suppressions continue to work. Bandit-style `# nosec`
comments are also supported, including selective suppressions:

```python
assert condition  # nosec
assert condition  # nosec B101
assert condition  # nosec S101
```

This lets the same source-level suppression work with both Bandit and
flake8-bandit.

## Development

Install the test dependencies and run the contract suite:

```console
python -m pip install --editable ".[test]"
python -m pytest
```

See the [5.0 migration notes and changelog](CHANGELOG.md) when upgrading from
4.x, and the [release checklist](docs/RELEASING.md) for building, validating,
and publishing a release.
