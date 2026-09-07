"""Validate distribution metadata and, when supplied, the release tag."""

from __future__ import annotations

import argparse
from email.parser import BytesParser
from pathlib import Path
import re
import tarfile
import zipfile


def _metadata(path: Path):
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            candidates = [
                name
                for name in archive.namelist()
                if name.endswith(".dist-info/METADATA")
            ]
            if len(candidates) != 1:
                raise ValueError(
                    f"{path.name}: expected one wheel METADATA file"
                )
            content = archive.read(candidates[0])
    else:
        with tarfile.open(path, "r:gz") as archive:
            candidates = [
                member
                for member in archive.getmembers()
                if member.isfile()
                and len(Path(member.name).parts) == 2
                and Path(member.name).name == "PKG-INFO"
            ]
            if len(candidates) != 1:
                raise ValueError(
                    f"{path.name}: expected one top-level PKG-INFO file"
                )
            with archive.extractfile(candidates[0]) as metadata_file:
                content = metadata_file.read()
    return BytesParser().parsebytes(content)


def validate_distributions(directory: Path, tag: str | None = None) -> str:
    """Require one matching wheel and sdist, without importing package code."""
    paths = list(directory.iterdir())
    wheels = [
        path for path in paths if path.is_file() and path.suffix == ".whl"
    ]
    sdists = [
        path for path in paths
        if path.is_file() and path.name.endswith(".tar.gz")
    ]
    if len(paths) != 2 or len(wheels) != 1 or len(sdists) != 1:
        raise ValueError(
            "expected exactly one wheel and one source distribution"
        )

    versions = set()
    for path in (wheels[0], sdists[0]):
        metadata = _metadata(path)
        name = re.sub(r"[-_.]+", "-", metadata.get("Name", "")).lower()
        version = metadata.get("Version", "")
        if name != "flake8-bandit" or not version:
            raise ValueError(
                f"{path.name}: invalid package name or missing version"
            )
        if path.suffix == ".whl":
            expected_name = f"flake8_bandit-{version}-py3-none-any.whl"
        else:
            expected_name = f"flake8_bandit-{version}.tar.gz"
        if path.name != expected_name:
            raise ValueError(
                f"{path.name}: filename does not match its metadata"
            )
        versions.add(version)

    if len(versions) != 1:
        raise ValueError("wheel and source distribution versions do not match")
    version = versions.pop()
    if tag and tag != f"v{version}":
        raise ValueError(f"release tag {tag!r} must be 'v{version}'")
    return version


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--tag", help="Expected release tag, including the v prefix"
    )
    args = parser.parse_args()
    try:
        version = validate_distributions(args.directory, args.tag)
    except (
        OSError, ValueError, tarfile.TarError, zipfile.BadZipFile
    ) as error:
        parser.exit(1, f"Distribution validation failed: {error}\n")
    print(
        f"Verified flake8-bandit {version}: "
        "matching wheel and source distribution"
    )


if __name__ == "__main__":
    main()
