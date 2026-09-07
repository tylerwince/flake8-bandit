from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import tarfile
import zipfile

import pytest


script = Path(__file__).resolve().parents[1] / "scripts" / "check_release.py"
spec = importlib.util.spec_from_file_location("check_release", script)
check_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_release)


def make_distributions(tmp_path, wheel_version="5.0.0", sdist_version="5.0.0"):
    wheel = tmp_path / f"flake8_bandit-{wheel_version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            f"flake8_bandit-{wheel_version}.dist-info/METADATA",
            "Metadata-Version: 2.4\nName: flake8-bandit\n"
            f"Version: {wheel_version}\n",
        )

    sdist = tmp_path / f"flake8_bandit-{sdist_version}.tar.gz"
    with tarfile.open(sdist, "w:gz") as archive:
        content = (
            "Metadata-Version: 2.4\nName: flake8-bandit\n"
            f"Version: {sdist_version}\n"
        ).encode()
        member = tarfile.TarInfo(f"flake8_bandit-{sdist_version}/PKG-INFO")
        member.size = len(content)
        archive.addfile(member, io.BytesIO(content))
    return wheel, sdist


@pytest.mark.parametrize("tag", [None, "", "v5.0.0"])
def test_matching_distributions_and_tag(tmp_path, tag):
    make_distributions(tmp_path)
    assert check_release.validate_distributions(tmp_path, tag) == "5.0.0"


@pytest.mark.parametrize("tag", ["v4.1.1", "5.0.0", "v5.0.1"])
def test_rejects_mismatched_tag(tmp_path, tag):
    make_distributions(tmp_path)
    with pytest.raises(ValueError, match="release tag"):
        check_release.validate_distributions(tmp_path, tag)


def test_rejects_mismatched_distribution_versions(tmp_path):
    make_distributions(tmp_path, sdist_version="5.0.1")
    with pytest.raises(ValueError, match="versions do not match"):
        check_release.validate_distributions(tmp_path)


def test_rejects_renamed_distribution(tmp_path):
    wheel, _ = make_distributions(tmp_path)
    wheel.rename(tmp_path / "flake8_bandit-5.0.1-py3-none-any.whl")
    with pytest.raises(ValueError, match="filename does not match"):
        check_release.validate_distributions(tmp_path)


def test_rejects_extra_stale_distributions(tmp_path):
    make_distributions(tmp_path)
    (tmp_path / "flake8_bandit-4.1.1-py3-none-any.whl").touch()
    with pytest.raises(ValueError, match="exactly one wheel"):
        check_release.validate_distributions(tmp_path)


def test_rejects_missing_distribution(tmp_path):
    wheel, _ = make_distributions(tmp_path)
    wheel.unlink()
    with pytest.raises(ValueError, match="exactly one wheel"):
        check_release.validate_distributions(tmp_path)


def test_rejects_missing_metadata(tmp_path):
    wheel, _ = make_distributions(tmp_path)
    with zipfile.ZipFile(wheel, "w"):
        pass
    with pytest.raises(ValueError, match="one wheel METADATA"):
        check_release.validate_distributions(tmp_path)
