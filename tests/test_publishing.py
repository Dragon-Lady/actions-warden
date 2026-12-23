"""Inert workflow text only."""
from textwrap import indent

import pytest

from actions_warden import scan_workflow_text


def check(yaml):
    findings = []
    scan_workflow_text("release.yml", yaml, findings)
    hits = [f for f in findings if f["type"].startswith("workflow-pypi-")]
    assert all(not f["evidence"] and f["line"] > 0 for f in hits)
    return {f["type"][14:]: f["severity"] for f in hits}


def job(build, publish, env="environment: pypi", perm="permissions: {id-token: write}"):
    steps = "\n".join("- " + s for s in (build, publish) if s)
    return ("on: release\njobs:\n  upload:\n" +
            indent(f"{env}\n{perm}\nsteps:\n" + indent(steps, "  "), "    "))


@pytest.mark.parametrize("trigger", ["release", "push"])
def test_folded_release(trigger):
    sample = job("run: >-\n    uv\n    build\n    --wheel\n    .",
                 "run: >-\n    uv\n    publish\n    --trusted-publishing always",
                 perm="permissions:\n  contents: read\n  id-token: write")
    assert check(sample.replace("on: release", "on: " + trigger)) == {"build-and-publish": "high"}


@pytest.mark.parametrize("build", ["run: python -m build", "run: python3.12 -m build --wheel",
                                   "run: pip wheel .", "run: poetry build", "run: uv build",
                                   "run: |\n    set -e\n    uv build && echo done"])
@pytest.mark.parametrize("publish", ["uses: pypa/gh-action-pypi-publish@v1", "run: uv publish",
                                     "run: python -m twine upload dist/*"])
def test_publishers(build, publish):
    assert check(job(build, publish)) == {"build-and-publish": "high"}


def test_job_local_permissions():
    prefix = "permissions: write-all\n"
    assert check(prefix + job("run: uv build", "run: uv publish", perm=""))
    assert not check(prefix + job("run: uv build", "run: uv publish", perm="permissions: {}"))
    assert not check(job("run: uv build", "run: uv publish", perm="permissions: {contents: read}"))
    assert check(job("run: uv build", "run: uv publish", env="")) == {
        "build-and-publish": "high", "environment-review": "medium"}
    assert check(job("", "run: uv publish", env="")) == {"environment-review": "medium"}


def test_separate_jobs_and_dynamic_environment():
    sample = job("", "run: uv publish", env="environment:\n  name: pypi")
    assert not check(sample + "\n  compile:\n    steps:\n    - run: uv build")
    assert check(sample.replace("name: pypi", "name: $" + "{{ inputs.stage }}")) == {
        "environment-review": "medium"}


@pytest.mark.parametrize("build", ["name: uv build\n  run: true", "run: echo uv build",
                                   "run: uv build-info", "run: twine check dist/*", "run: uv run pytest"])
def test_non_builds(build):
    assert not check(job(build, "run: uv publish"))
    assert not check(job("run: uv build", "run: echo uv publish"))
