from __future__ import annotations

import ast
import logging

import pytest
from bandit.core import extension_loader

from flake8_bandit import BanditTester
from flake8_bandit import Flake8BanditConfig
from flake8_bandit import _load_config


@pytest.fixture(autouse=True)
def clear_config_cache():
    _load_config.cache_clear()
    yield
    _load_config.cache_clear()


def run_plugin(source: str, filename: str = "example.py"):
    return list(
        BanditTester(
            tree=ast.parse(source),
            filename=filename,
            lines=source.splitlines(keepends=True),
        ).run()
    )


def codes(findings):
    return [finding[2].split(maxsplit=1)[0] for finding in findings]


def test_reports_representative_bandit_rule_with_s_prefix():
    findings = run_plugin("assert True\n")

    assert codes(findings) == ["S101"]
    assert findings[0][0:2] == (1, 0)
    assert "assert" in findings[0][2].lower()
    assert "(CL:" not in findings[0][2]
    assert "risk:" not in findings[0][2]


def test_translates_only_the_bandit_rule_prefix():
    findings = run_plugin("import random\nrandom.random()\n")

    assert codes(findings) == ["S311"]
    assert findings[0][2].startswith("S311 ")


@pytest.mark.skipif(
    not extension_loader.MANAGER.check_id("B613"),
    reason="Bandit version does not provide the file-level B613 rule",
)
def test_runs_bandit_file_level_checks():
    source = f'value = "safe{chr(0x202E)}unsafe"\n'

    assert codes(run_plugin(source)) == ["S613"]


@pytest.mark.parametrize(
    "comment",
    [
        "# nosec",
        "# nosec B101",
        "# nosec: B101",
        "# nosec S101",
        "# nosec: assert_used",
    ],
)
def test_nosec_suppresses_findings(comment):
    assert run_plugin(f"assert True  {comment}\n") == []


def test_selective_nosec_does_not_suppress_a_different_rule():
    findings = run_plugin("assert True  # nosec B102\n")

    assert codes(findings) == ["S101"]


def test_similar_comment_text_is_not_treated_as_nosec():
    findings = run_plugin("assert True  # nosecurity review completed\n")

    assert codes(findings) == ["S101"]


def test_uppercase_nosec_does_not_suppress_finding():
    findings = run_plugin("assert True  # NOSEC\n")

    assert codes(findings) == ["S101"]


def test_nosec_on_multiline_statement_suppresses_finding():
    source = """\
import subprocess
subprocess.Popen(
    "echo unsafe",
    shell=True,  # nosec B602
)
"""

    assert "S602" not in codes(run_plugin(source))


def test_reads_skips_from_bandit_ini(tmp_path, monkeypatch):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nskips = B101\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert run_plugin("assert True\n", str(tmp_path / "example.py")) == []


def test_accepts_flake8_rule_prefix_in_bandit_ini(tmp_path, monkeypatch):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nskips = S101\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert run_plugin("assert True\n", str(tmp_path / "example.py")) == []


def test_honors_project_relative_excludes(tmp_path, monkeypatch):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nexclude = /tests/, scripts\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert (
        run_plugin("assert True\n", str(tmp_path / "tests" / "test_example.py"))
        == []
    )
    assert codes(run_plugin("assert True\n", str(tmp_path / "src" / "app.py"))) == [
        "S101"
    ]


def test_honors_project_relative_targets(tmp_path, monkeypatch):
    (tmp_path / ".bandit").write_text(
        "[bandit]\ntargets = src\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert run_plugin("assert True\n", str(tmp_path / "tests" / "test_app.py")) == []
    assert codes(run_plugin("assert True\n", str(tmp_path / "src" / "app.py"))) == [
        "S101"
    ]


@pytest.mark.parametrize("target", [".", "./", "./."])
def test_project_root_targets_include_project_files(
    tmp_path, monkeypatch, target
):
    (tmp_path / ".bandit").write_text(
        f"[bandit]\ntargets = {target}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert codes(run_plugin("assert True\n", "example.py")) == ["S101"]
    assert codes(run_plugin("assert True\n", str(tmp_path / "src" / "app.py"))) == [
        "S101"
    ]
    assert run_plugin("assert True\n", str(tmp_path.parent / "outside.py")) == []
    assert run_plugin("assert True\n", "../outside.py") == []


@pytest.mark.parametrize("excluded", [".", "./", "./."])
def test_project_root_excludes_apply_only_to_project_files(
    tmp_path, monkeypatch, excluded
):
    (tmp_path / ".bandit").write_text(
        f"[bandit]\nexclude = {excluded}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert run_plugin("assert True\n", "example.py") == []
    assert run_plugin("assert True\n", str(tmp_path / "src" / "app.py")) == []
    assert codes(
        run_plugin("assert True\n", str(tmp_path.parent / "outside.py"))
    ) == ["S101"]
    assert codes(run_plugin("assert True\n", "../outside.py")) == ["S101"]


@pytest.mark.parametrize("pattern", ["src/.", "./src/.", "src//./"])
@pytest.mark.parametrize("option", ["targets", "exclude"])
def test_literal_directory_patterns_normalize_dot_components(
    tmp_path, monkeypatch, option, pattern
):
    (tmp_path / ".bandit").write_text(
        f"[bandit]\n{option} = {pattern}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    source_codes = codes(run_plugin("assert True\n", "src/app.py"))
    other_codes = codes(run_plugin("assert True\n", "src_other/app.py"))
    assert source_codes == (["S101"] if option == "targets" else [])
    assert other_codes == ([] if option == "targets" else ["S101"])


def test_loads_bandit_configuration_from_pyproject(tmp_path, monkeypatch):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nconfigfile = pyproject.toml\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[tool.bandit]\nskips = ["B101"]\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert run_plugin("assert True\n", str(tmp_path / "example.py")) == []


def test_honors_excludes_from_pyproject(tmp_path, monkeypatch):
    (tmp_path / ".bandit").write_text(
        "[bandit]\nconfigfile = pyproject.toml\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[tool.bandit]\nexclude_dirs = ["*/tests/*"]\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert (
        run_plugin("assert True\n", str(tmp_path / "tests" / "test_example.py"))
        == []
    )


def test_yaml_bandit_file_falls_back_without_aborting(
    tmp_path, monkeypatch, caplog
):
    (tmp_path / ".bandit").write_text(
        "skips:\n  - B101\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    with caplog.at_level(logging.WARNING, logger="flake8_bandit"):
        findings = run_plugin("assert True\n", str(tmp_path / "example.py"))

    assert codes(findings) == ["S101"]
    assert "ignoring invalid .bandit file" in caplog.text


@pytest.mark.parametrize(
    ("configfile", "contents"),
    [
        ("missing.yaml", None),
        ("malformed.yaml", "tests: [\n"),
    ],
)
def test_invalid_configfile_falls_back_without_aborting(
    tmp_path,
    monkeypatch,
    caplog,
    configfile,
    contents,
):
    (tmp_path / ".bandit").write_text(
        f"[bandit]\nconfigfile = {configfile}\n",
        encoding="utf-8",
    )
    if contents is not None:
        (tmp_path / configfile).write_text(contents, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with caplog.at_level(logging.WARNING, logger="flake8_bandit"):
        findings = run_plugin("assert True\n", str(tmp_path / "example.py"))

    assert codes(findings) == ["S101"]
    assert "unable to load configfile" in caplog.text


def test_relative_filename_does_not_emit_bandit_module_warning(caplog):
    with caplog.at_level(logging.WARNING, logger="bandit.core.node_visitor"):
        run_plugin("assert True\n", "example.py")

    assert "Unable to find qualified name" not in caplog.text


def test_loads_source_from_stdin(monkeypatch):
    monkeypatch.setattr(
        "flake8_bandit.stdin_utils.stdin_get_value",
        lambda: "assert True\n",
    )

    findings = list(BanditTester(tree=None, filename="-", lines=None).run())

    assert codes(findings) == ["S101"]


def test_config_path_is_resolved_relative_to_bandit_file(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".bandit").write_text(
        "[bandit]\nconfigfile = config/bandit.yaml\n",
        encoding="utf-8",
    )
    config_directory = project / "config"
    config_directory.mkdir()
    (config_directory / "bandit.yaml").write_text(
        "skips:\n  - B101\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    config = Flake8BanditConfig.from_config_file(project / ".bandit")

    assert config.profile["exclude"] == {"B101"}
