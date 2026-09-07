from __future__ import annotations

import os
import subprocess
import sys

import pytest
from bandit.core import extension_loader


def run_flake8(tmp_path, source, *arguments, encoding="utf-8"):
    source_path = tmp_path / "example.py"
    source_path.write_text(source, encoding=encoding)
    environment = os.environ.copy()
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "flake8",
            "--isolated",
            "--select=S",
            "--format=%(code)s:%(row)d:%(text)s",
            *arguments,
            source_path.name,
        ],
        cwd=tmp_path,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )


def test_flake8_discovers_plugin_and_reports_finding(tmp_path):
    result = run_flake8(tmp_path, "assert True\n")

    assert result.returncode == 1
    assert result.stdout.startswith("S101:1:")
    assert "Unable to find qualified name" not in result.stderr


def test_flake8_honors_nosec(tmp_path):
    result = run_flake8(tmp_path, "assert True  # nosec B101\n")

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""


def test_flake8_honors_noqa(tmp_path):
    result = run_flake8(tmp_path, "assert True  # noqa: S101\n")

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""


def test_flake8_honors_bandit_configuration(tmp_path):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nskips = B101\n",
        encoding="utf-8",
    )

    result = run_flake8(tmp_path, "assert True\n")

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""


def test_flake8_does_not_abort_for_yaml_bandit_file(tmp_path):
    (tmp_path / ".bandit").write_text(
        "skips:\n  - B101\n",
        encoding="utf-8",
    )

    result = run_flake8(tmp_path, "assert True\n")

    assert result.returncode == 1
    assert result.stdout.startswith("S101:1:")
    assert "Traceback" not in result.stderr


def test_flake8_does_not_abort_for_missing_configfile(tmp_path):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nconfigfile = missing.yaml\n",
        encoding="utf-8",
    )

    result = run_flake8(tmp_path, "assert True\n")

    assert result.returncode == 1
    assert result.stdout.startswith("S101:1:")
    assert "Traceback" not in result.stderr


def test_flake8_accepts_source_from_stdin(tmp_path):
    environment = os.environ.copy()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "flake8",
            "--isolated",
            "--select=S",
            "--stdin-display-name=example.py",
            "-",
        ],
        cwd=tmp_path,
        env=environment,
        input="assert True\n",
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    assert "S101" in result.stdout
    assert result.stderr == ""


@pytest.mark.skipif(
    not extension_loader.MANAGER.check_id("B613"),
    reason="Bandit version does not provide the file-level B613 rule",
)
@pytest.mark.parametrize("encoding", ["iso8859-8", "cp1255", "utf-7", "utf-8-sig"])
@pytest.mark.parametrize("prefix", ["", "#!/usr/bin/env python\n"])
@pytest.mark.parametrize("use_stdin", [False, True])
def test_file_checks_preserve_source_encoding(tmp_path, encoding, prefix, use_stdin):
    source = f'{prefix}# coding: {encoding}\nvalue = "safe\u200funsafe"\n'
    expected_line = 2 + prefix.count("\n")

    if use_stdin:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "flake8",
                "--isolated",
                "--select=S",
                "--format=%(code)s:%(row)d:%(text)s",
                "--stdin-display-name=not-on-disk.py",
                "-",
            ],
            cwd=tmp_path,
            input=source.encode(encoding),
            check=False,
            capture_output=True,
        )
        stdout = result.stdout.decode("utf-8")
        stderr = result.stderr.decode("utf-8")
    else:
        result = run_flake8(tmp_path, source, encoding=encoding)
        stdout, stderr = result.stdout, result.stderr

    assert result.returncode == 1
    assert stdout.startswith(f"S613:{expected_line}:")
    assert stderr == ""


@pytest.mark.parametrize("declared_encoding", ["ascii", "unknown-encoding"])
@pytest.mark.parametrize("use_stdin", [False, True])
def test_flake8_encoding_fallback_does_not_abort(
    tmp_path, declared_encoding, use_stdin
):
    source = f'# coding: {declared_encoding}\nassert "é"\n'
    if use_stdin:
        result = subprocess.run(
            [sys.executable, "-m", "flake8", "--isolated", "--select=S", "-"],
            cwd=tmp_path,
            input=source.encode("utf-8"),
            capture_output=True,
            check=False,
        )
        stdout, stderr = result.stdout.decode(), result.stderr.decode()
    else:
        result = run_flake8(tmp_path, source)
        stdout, stderr = result.stdout, result.stderr

    assert result.returncode == 1
    assert "S101" in stdout
    assert stderr == ""


@pytest.mark.skipif(
    not extension_loader.MANAGER.check_id("B613"),
    reason="Bandit version does not provide the file-level B613 rule",
)
def test_file_checks_use_flake8_decoded_stdin_after_encoding_fallback(tmp_path):
    source = '# coding: ascii\nvalue = "safe\u200funsafe"\n'
    result = subprocess.run(
        [sys.executable, "-m", "flake8", "--isolated", "--select=S", "-"],
        cwd=tmp_path,
        input=source.encode("utf-8"),
        capture_output=True,
        check=False,
    )

    assert result.returncode == 1
    assert b"S613" in result.stdout
    assert result.stderr == b""
