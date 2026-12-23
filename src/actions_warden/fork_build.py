"""Ordered, job-local checks for common block-style workflow syntax."""

import re

from . import workflow

_HEAD = re.compile(
    r"github\.event\.(?:workflow_run\.(?:head_(?:sha|branch|repository)|pull_requests\[\d+\]\.head)"
    r"|pull_request\.head)|github\.head_ref|refs/pull/"
)
_SELECTOR = re.compile(r"""(?:^|[{,]\s*)['"]?(?:ref|repository)['"]?\s*:\s*(.*)""", re.M)
_INDIRECT = re.compile(r"\b(?:steps|needs)\.[\w-]+\.outputs\.|\bfromjson\(")
_SECRET = re.compile(r"\bsecrets\s*[.\[]|\btojson\(\s*secrets\s*\)")
_WRITE = re.compile(r"""(?:^|[{,]\s*)['"]?[\w-]+['"]?\s*:\s*['"]?write(?:-all)?\b""", re.M)
_BUILD = re.compile(
    r"(?:^|[\n;&|])[^\S\n]*(?:npm|npx|pnpm|yarn|bun|make|pip3?|uv|poetry|cargo|go|"
    r"python[\d.]*|node|bash|sh|pwsh|ruby|deno|gradle|mvn|\./\S+)(?:\s|$)"
)


def _selectors(inputs):
    """Keep folded or literal ref values separate from other checkout inputs."""
    continuation = False
    for line in inputs.splitlines():
        match = _SELECTOR.search(line)
        if match:
            value = match.group(1)
            continuation = value.startswith((">", "|")) or not value
            yield value
        elif re.match(r"""['"]?[\w-]+['"]?\s*:""", line):
            continuation = False
        elif continuation:
            yield line


def _job_findings(job, inherited_write, inherited_secret):
    props = list(workflow.blocks(job[1:]))
    permissions = next((workflow.text(p) for p in props if workflow.key(p[0]) == "permissions"), None)
    write = inherited_write if permissions is None else bool(_WRITE.search(permissions))
    privileged = write or inherited_secret or bool(_SECRET.search(workflow.text(job)))
    source = None
    executed = False
    for step in workflow.steps(job[1:]):
        fields = {key: workflow.text(rows) for key, rows in workflow.step_fields(step).items()}
        action = fields.get("uses", "").split("@", 1)[0]
        if action in ("actions/download-artifact", "dawidd6/action-download-artifact"):
            source = "artifact"
        elif action == "actions/checkout":
            selectors = " ".join(_selectors(fields.get("with", "")))
            if _HEAD.search(selectors) or _INDIRECT.search(selectors):
                source = "checkout"
        elif action == "actions/upload-artifact" and executed:
            yield "medium", "artifact-upload", step[0][0], (
                "An artifact upload follows a build using potentially untrusted input. "
                "Inspect the upload paths and artifact visibility before sharing logs."
            )
        elif source and not executed and (
            action.startswith("./") or _BUILD.search(fields.get("run", ""))
        ):
            executed = True
            detail = "Secret or write access detected." if privileged else "Check effective permissions."
            yield "high" if privileged else "medium", source, step[0][0], (
                "A build or local action follows a potentially untrusted "
                + ("checkout. " if source == "checkout" else "artifact download. ")
                + detail + " Verify the source and isolate builds from privileged jobs."
            )


def inspect_workflow(sections):
    trigger = workflow.text(sections.get("on", []))
    if not re.search(r"\b(?:workflow_run|pull_request_target)\b", trigger):
        return
    write = bool(_WRITE.search(workflow.text(sections.get("permissions", []))))
    env_privileged = bool(_SECRET.search(workflow.text(sections.get("env", []))))
    for job in workflow.blocks(sections.get("jobs", [])[1:]):
        yield from _job_findings(job, write, env_privileged)
