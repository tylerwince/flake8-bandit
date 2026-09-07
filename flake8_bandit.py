"""Run Bandit security checks as a Flake8 extension."""

from __future__ import annotations

import ast
import configparser
import fnmatch
import io
import logging
import re
import tokenize
from functools import lru_cache
from pathlib import Path
from typing import Dict, NamedTuple, Set, Tuple

import pycodestyle
from bandit.core import extension_loader
from bandit.core import utils as bandit_utils
from bandit.core.config import BanditConfig
from bandit.core.meta_ast import BanditMetaAst
from bandit.core.metrics import Metrics
from bandit.core.node_visitor import BanditNodeVisitor
from bandit.core.test_set import BanditTestSet
from flake8 import utils as stdin_utils

__version__ = "5.0.0"

_NOSEC_COMMENT = re.compile(
    r"#\s*nosec\b(?::?\s*(?P<tests>[^#]+))?",
)
_NOSEC_TEST = re.compile(r"\b(?:[BS]\d+|[a-z][a-z0-9_]*)\b", re.IGNORECASE)
_CODING_COOKIE = re.compile(
    r"(^[ \t\f]*#.*?coding[:=][ \t]*)([-\w.]+)", re.ASCII
)
_GLOB_CHARACTERS = frozenset("*?[")
_LOGGER = logging.getLogger(__name__)


def _error_summary(error: Exception) -> str:
    return str(error).splitlines()[0]


class Flake8BanditConfig(NamedTuple):
    """Bandit configuration relevant to a single-file Flake8 check."""

    bandit_config: BanditConfig
    profile: Dict[str, Set[str]]
    project_root: Path
    target_paths: Tuple[str, ...]
    excluded_paths: Tuple[str, ...]

    @classmethod
    def from_config_file(
        cls, config_path: str | Path = ".bandit"
    ) -> "Flake8BanditConfig":
        """Load and cache Bandit's project-level configuration."""

        return _load_config(Path(config_path).resolve())

    def includes(self, filename: str) -> bool:
        """Return whether *filename* is inside configured targets and excludes."""

        if filename in ("stdin", "-", "<stdin>"):
            return True

        path = Path(filename)
        if not path.is_absolute():
            path = Path.cwd() / path
        path = path.resolve()

        try:
            candidate = path.relative_to(self.project_root).as_posix()
        except ValueError:
            candidate = path.as_posix()

        if any(_path_matches(candidate, pattern) for pattern in self.excluded_paths):
            return False
        if self.target_paths and not any(
            _path_matches(candidate, pattern) for pattern in self.target_paths
        ):
            return False
        return True


@lru_cache(maxsize=32)
def _load_config(config_path: Path) -> Flake8BanditConfig:
    project_root = config_path.parent
    ini_options: Dict[str, str] = {}

    if config_path.is_file():
        parser = configparser.ConfigParser(interpolation=None)
        try:
            with config_path.open(encoding="utf-8") as config_file:
                parser.read_file(config_file)
            ini_options = dict(parser.items("bandit"))
        except (configparser.Error, OSError, UnicodeError) as error:
            _LOGGER.warning(
                "flake8-bandit: ignoring invalid .bandit file %s: %s",
                config_path,
                _error_summary(error),
            )

    bandit_config_path = ini_options.get("configfile")
    if bandit_config_path:
        resolved_config_path = Path(bandit_config_path).expanduser()
        if not resolved_config_path.is_absolute():
            resolved_config_path = project_root / resolved_config_path
        resolved_config_path = resolved_config_path.resolve()
        try:
            bandit_config = BanditConfig(str(resolved_config_path))
        except bandit_utils.ConfigError as error:
            _LOGGER.warning(
                "flake8-bandit: unable to load configfile %s; "
                "using Bandit defaults: %s",
                resolved_config_path,
                _error_summary(error),
            )
            bandit_config = BanditConfig()
    else:
        bandit_config = BanditConfig()

    profile = {
        "include": _bandit_codes(bandit_config.get_option("tests")),
        "exclude": _bandit_codes(bandit_config.get_option("skips")),
    }
    profile["include"].update(_bandit_codes(ini_options.get("tests")))
    profile["exclude"].update(_bandit_codes(ini_options.get("skips")))

    config_excludes = bandit_config.get_option("exclude_dirs") or ()
    excluded_paths = tuple(config_excludes) + _split_paths(
        ini_options.get("exclude")
    )

    return Flake8BanditConfig(
        bandit_config=bandit_config,
        profile=profile,
        project_root=project_root,
        target_paths=_split_paths(ini_options.get("targets")),
        excluded_paths=excluded_paths,
    )


def _split_paths(value: str | None) -> Tuple[str, ...]:
    if not value:
        return ()
    return tuple(path.strip() for path in value.split(",") if path.strip())


def _bandit_codes(value: object) -> Set[str]:
    if not value:
        return set()
    if isinstance(value, str):
        values = value.split(",")
    else:
        values = value
    return {
        _to_bandit_code(str(code).strip())
        for code in values
        if str(code).strip()
    }


def _to_bandit_code(code: str) -> str:
    if code[:1].upper() in {"B", "S"} and code[1:].isdigit():
        return f"B{code[1:]}"
    return code


def _to_flake8_code(code: str) -> str:
    if code.startswith("B") and code[1:].isdigit():
        return f"S{code[1:]}"
    return code


def _path_matches(filename: str, pattern: str) -> bool:
    candidate = filename.replace("\\", "/").removeprefix("./").strip("/")
    raw_pattern = str(pattern).replace("\\", "/")
    if not raw_pattern:
        return False
    normalized_pattern = raw_pattern.removeprefix("./").strip("/")

    if any(character in normalized_pattern for character in _GLOB_CHARACTERS):
        return any(
            fnmatch.fnmatch(candidate_variant, normalized_pattern)
            for candidate_variant in (candidate, f"./{candidate}")
        )

    normalized_pattern = Path(normalized_pattern).as_posix()
    if normalized_pattern == ".":
        # includes() keeps out-of-project candidates absolute.
        return not Path(filename).is_absolute()

    return candidate == normalized_pattern or candidate.startswith(
        f"{normalized_pattern}/"
    )


def _nosec_lines(source: str) -> Dict[int, Set[str] | None]:
    nosec_lines: Dict[int, Set[str] | None] = {}
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            parsed = _parse_nosec_comment(token.string)
            if parsed is not None:
                nosec_lines[token.start[0]] = parsed
    except tokenize.TokenError:
        pass
    return nosec_lines


def _parse_nosec_comment(comment: str) -> Set[str] | None:
    match = _NOSEC_COMMENT.search(comment)
    if match is None:
        return None

    requested_tests = match.group("tests")
    if not requested_tests:
        return set()

    test_ids = set()
    for test_match in _NOSEC_TEST.finditer(requested_tests):
        test_name = test_match.group(0)
        test_id = _to_bandit_code(test_name.upper())
        if not (test_id.startswith("B") and test_id[1:].isdigit()):
            test_id = extension_loader.MANAGER.get_test_id(test_name)
        if test_id:
            test_ids.add(test_id)
    return test_ids


def _bandit_filename(filename: str) -> str:
    if filename in ("stdin", "-", None):
        return "./stdin"
    path = Path(filename)
    if not path.is_absolute() and path.parent == Path("."):
        return f"./{path}"
    return str(path)


def _bandit_source(source: str) -> bytes:
    """Reconstruct bytes consistent with Flake8's already-decoded source."""

    try:
        encoding, _ = tokenize.detect_encoding(
            io.BytesIO(source.encode("utf-8")).readline
        )
        return source.encode(encoding)
    except (LookupError, SyntaxError, UnicodeError):
        # Flake8 can fall back when the coding cookie is invalid. Preserve its
        # decoded text and line numbers, correcting the cookie only in the byte
        # copy used by Bandit's file checks. Never re-read a stdin display name.
        lines = source.split("\n", 2)
        for index in range(min(2, len(lines))):
            lines[index] = _CODING_COOKIE.sub(
                r"\g<1>utf-8", lines[index], count=1
            )
        return "\n".join(lines).encode("utf-8")


class BanditTester:
    """Flake8 AST plugin that delegates security checks to Bandit."""

    name = "flake8-bandit"
    version = __version__

    def __init__(self, tree: ast.AST, filename: str, lines: list[str]):
        self.filename = filename
        self.tree = tree
        self.lines = lines

    def _check_source(self):
        config = Flake8BanditConfig.from_config_file()
        if not config.includes(self.filename):
            return []

        source = "".join(self.lines)
        scan_filename = _bandit_filename(self.filename)
        metrics = Metrics()
        metrics.begin(scan_filename)
        source_bytes = io.BytesIO(_bandit_source(source))
        visitor = BanditNodeVisitor(
            fname=scan_filename,
            fdata=source_bytes,
            metaast=BanditMetaAst(),
            testset=BanditTestSet(
                config.bandit_config,
                profile=config.profile,
            ),
            debug=False,
            nosec_lines=_nosec_lines(source),
            metrics=metrics,
        )
        visitor.process(source)

        return [
            {
                "test_id": _to_flake8_code(item.test_id),
                "issue_text": item.text,
                "line_number": item.lineno,
            }
            for item in visitor.tester.results
        ]

    def run(self):
        """Yield Flake8-formatted Bandit findings."""

        if not self.tree or not self.lines:
            self._load_source()
        for warning in self._check_source():
            message = f"{warning['test_id']} {warning['issue_text']}"
            yield (warning["line_number"], 0, message, type(self))

    def _load_source(self):
        """Load source for direct plugin use and Flake8 stdin checks."""

        if self.filename in ("stdin", "-", None):
            self.filename = "stdin"
            self.lines = stdin_utils.stdin_get_value().splitlines(True)
        else:
            self.lines = pycodestyle.readlines(self.filename)
        if not self.tree:
            self.tree = ast.parse("".join(self.lines))
