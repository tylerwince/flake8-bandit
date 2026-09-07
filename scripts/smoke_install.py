"""Exercise an installed distribution without pytest or the source checkout.

Run with the Python interpreter from a fresh environment containing only the
built wheel or sdist and its runtime dependencies. All Flake8 subprocesses run
in a temporary project, with PYTHONPATH removed to avoid source-tree imports.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path


def check(project: Path, expected_codes: list[str]) -> None:
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "flake8",
            "--isolated",
            "--select=S",
            "--format=%(code)s",
            "example.py",
        ],
        cwd=project,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    expected_exit = 1 if expected_codes else 0
    if (
        result.returncode != expected_exit
        or result.stdout.splitlines() != expected_codes
        or result.stderr
    ):
        raise RuntimeError(
            f"Expected exit {expected_exit}, findings {expected_codes}, and no "
            f"warnings; got exit {result.returncode}, stdout={result.stdout!r}, "
            f"stderr={result.stderr!r}"
        )


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="flake8-bandit-smoke-") as directory:
        project = Path(directory)
        source = project / "example.py"
        source.write_text("assert True\n", encoding="utf-8")
        check(project, ["S101"])

        source.write_text("assert True  # nosec B101\n", encoding="utf-8")
        check(project, [])

        source.write_text("assert True\n", encoding="utf-8")
        config = project / ".bandit"
        config.write_text("[bandit]\ntargets = .\n", encoding="utf-8")
        check(project, ["S101"])

        config.write_text(
            "[bandit]\nconfigfile = pyproject.toml\n", encoding="utf-8"
        )
        (project / "pyproject.toml").write_text(
            '[tool.bandit]\nskips = ["B101"]\n', encoding="utf-8"
        )
        check(project, [])

    print(f"Installed flake8-bandit {version('flake8-bandit')} smoke checks passed.")


if __name__ == "__main__":
    main()
