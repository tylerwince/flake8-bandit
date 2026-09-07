# Releasing flake8-bandit

Preparing release files is not approval to commit, tag, push, or publish.
Obtain explicit maintainer approval for those actions. Pushing a `v*` tag
starts the release workflow and can publish to PyPI once its checks and
environment approval pass.

## One-time external setup

These settings live outside the repository. Their presence is not established
by a successful local test run or by these workflow files.

1. In the existing `flake8-bandit` project on PyPI, register a GitHub Trusted
   Publisher with owner `tylerwince`, repository `flake8-bandit`, workflow
   filename `release.yaml`, and environment `pypi`. The workflow filename is
   not the workflow's display name. Follow PyPI's
   [Trusted Publisher setup instructions](https://docs.pypi.org/trusted-publishers/adding-a-publisher/).
2. In this repository's GitHub settings, create the `pypi` environment. Require
   maintainer review before deployment, prevent self-review where appropriate,
   and allow deployments only from the intended `v*` tags. Protect release
   tags and the main branch against unauthorized changes. See GitHub's
   [deployment environment documentation](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
3. Confirm that the selected reviewers can approve releases and that PyPI's
   registered owner, repository, workflow, and environment exactly match these
   files. No `PYPI_API_TOKEN` secret is used by this workflow. Do not remove any
   existing credential until its other uses have been checked and the owner
   has approved removal.

The PyPI job remains in `release.yaml`, not inside the reusable CI workflow.
Only that job receives `id-token: write`; build and test jobs have read-only
repository access. This follows the publishing action's
[Trusted Publishing guidance](https://github.com/pypa/gh-action-pypi-publish#trusted-publishing).

## Prepare and verify locally

- Review the working tree and preserve unrelated changes. Update
  `flake8_bandit.__version__`, this release's changelog, and compatibility
  documentation together. The intended tag is `v` followed by the exact
  package version, for example `v5.0.0`.
- Review the [5.0 migration notes](../CHANGELOG.md), especially the Python
  support change and newly effective `# nosec` suppressions.
- Install the test dependencies and run `python -m pytest`. Exercise both
  current dependencies and Bandit 1.7.9 / Flake8 5.0.0 on Python 3.10.
- Install `build` and `twine`, then use `python -m build --outdir PATH` with a
  new, empty output directory. Run `python -m twine check PATH/*` and
  `python scripts/check_release.py PATH --tag v5.0.0`, substituting the intended
  version. Old distributions must not be mixed into the candidate directory.
- Install the candidate wheel and source distribution separately in fresh
  Python 3.10 and 3.14 virtual environments. Do not install the `test` extra or
  pytest in those environments. Run `python -m pip check`, then run
  `scripts/smoke_install.py` by absolute path using that environment's Python.
  This tests the installed package, not an editable source checkout, and
  catches runtime dependencies that pytest could otherwise supply indirectly.
- Inspect the resulting wheel and source archive. Confirm the module, Flake8
  entry point, license, dependency metadata, and README are included.
- If workflow files changed, validate them with `actionlint`. Local checks do
  not replace a successful hosted CI run or verify PyPI authentication.

## Publish — only after explicit approval

1. Obtain approval for the exact changes, commit, release version, and intended
   push/publication. Commit and push only the approved work. Verify that the
   chosen commit has passed CI and that the PyPI version is not already in use.
2. Create the matching release tag on that exact approved commit and push only
   that tag. Do not use a broad `--tags` push. A pushed tag starts publishing
   verification; it is not merely a local release marker.
3. Open the Release workflow run and verify its commit SHA. Its `verify` job
   calls `ci.yaml` from that same commit, reruns the full Python 3.10–3.14
   matrix and dependency floor, builds the distributions, checks metadata and
   tag equality, and runs the four clean wheel/source installation checks.
   Same-repository reusable workflows use the caller's commit as documented
   by [GitHub](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#calling-a-reusable-workflow).
4. Approve the `pypi` environment only after all verification succeeds and the
   artifact names/version match the intended release. The publishing job
   downloads the same immutable artifact ID tested by CI, fails on an artifact
   digest mismatch, and publishes without checking out or executing package
   build code. It does not rebuild or silently skip an existing PyPI file.
5. Verify the completed PyPI release independently: version, both distribution
   files, metadata, and published hashes. Install that exact version from PyPI
   in a new environment and run the installed-package smoke test. Only then
   mark the changelog entry released and announce completion.

## Failed or partial releases

Do not move a published release tag or overwrite a published version. If a run
fails before upload, investigate and rerun only after approval; the same
verification gates still apply. If any file reached PyPI, inspect the package
state and hashes before deciding how to recover. A duplicate-file error is
intentional: do not enable `skip-existing` simply to turn the run green. Use a
new version for changed artifacts, and obtain approval for any corrective
publication or yanking decision.
