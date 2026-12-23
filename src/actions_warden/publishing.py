"""Static Python publishing boundaries in block-style GitHub Actions jobs."""
import re

from . import workflow

_OIDC = re.compile(r"""(?:^|[{,])\s*['"]?id-token['"]?\s*:\s*['"]?write['"]?\s*(?:$|[,}])""", re.M)
_PYTHON = r"python[\d.]*\s+-m\s+"
_BUILD = re.compile(r"(?:" + _PYTHON + r"build|(?:uv|poetry|hatch|pdm)\s+build|"
                    r"(?:" + _PYTHON + r")?pip3?\s+wheel)(?:\s|$)")
_PUBLISH = re.compile(r"(?:(?:uv|poetry|hatch|pdm)\s+publish|"
                      r"(?:" + _PYTHON + r")?twine\s+upload)(?:\s|$)")
_NAME = re.compile(r"""(?:^|[{,])\s*['"]?name['"]?\s*:\s*['"]?([\w.-]+)['"]?\s*(?:$|[,}])""", re.M)


def _value(rows):
    if not rows:
        return ""
    return "\n".join([rows[0][2].partition(":")[2].strip(" '\""), *[r[2] for r in rows[1:]]]).strip()


def _commands(rows):
    if not rows:
        return
    header = rows[0][2]
    if header.startswith(">"):
        script = " ".join(r[2] for r in rows[1:])
    elif header.startswith("|"):
        script = workflow.text(rows[1:])
    else:
        script = workflow.text(rows)
    for cmd in re.split(r"\n|&&|\|\||;", script.replace("\\\n", " ")):
        yield cmd.strip()


def inspect(sections):
    for job in workflow.blocks(sections.get("jobs", [])[1:]):
        props = {workflow.key(b[0]): b for b in workflow.blocks(job[1:])}
        permissions = _value(props.get("permissions", sections.get("permissions")))
        if permissions != "write-all" and not _OIDC.search(permissions):
            continue
        build = publish = None
        for step in workflow.steps(job[1:]):
            fields = workflow.step_fields(step)
            action = workflow.text(fields.get("uses", [])).split("@", 1)[0]
            if action == "pypa/gh-action-pypi-publish":
                publish = fields["uses"][0][0]
            for cmd in _commands(fields.get("run")):
                if _BUILD.match(cmd):
                    build = fields["run"][0][0]
                if _PUBLISH.match(cmd):
                    publish = fields["run"][0][0]
        if not publish:
            continue
        if build:
            yield "high", "build-and-publish", build, (
                "The same job builds Python packages and publishes with OIDC access. "
                "Build without token issuance and publish only reviewed artifacts in a separate job."
            )
        env = _value(props.get("environment"))
        if not (re.fullmatch(r"[\w.-]+", env) or _NAME.search(env)):
            yield "medium", "environment-review", publish, (
                "No fixed publishing environment identified. Verify the environment, "
                "required reviewers and permitted release tags in repository settings."
            )
