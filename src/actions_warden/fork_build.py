"""Ordered, job-local checks for common block-style workflow syntax."""

import re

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


def _records(lines):
    for number, raw in enumerate(lines, 1):
        body = raw.strip()
        if body and not body.startswith("#"):
            yield number, len(raw) - len(raw.lstrip()), body.split(" #", 1)[0].lower()


def _blocks(records, sequence=False):
    """Group siblings at their common indentation, preserving source lines."""
    if not records:
        return
    level = min(row[1] for row in records)
    block = []
    for row in records:
        if row[1] == level and row[2].startswith("- ") == sequence:
            if block:
                yield block
            block = []
        block.append(row)
    if block:
        yield block


def _key(row):
    return row[2].partition(":")[0].strip(" '\"")


def _text(rows):
    return "\n".join(row[2] for row in rows)


def _steps(rows):
    # A step list may be at the same indentation as its 'steps' key.
    if not rows:
        return
    level = min(row[1] for row in rows)
    start = None
    for i, row in enumerate(rows):
        if row[1] == level and not row[2].startswith("- "):
            if start is not None:
                yield from _blocks(rows[start:i], sequence=True)
                return
            if _key(row) == "steps":
                start = i + 1
    if start is not None:
        yield from _blocks(rows[start:], sequence=True)


def _step_fields(step):
    # Only direct step keys count. Text in a shell block cannot start a step.
    fields = {}
    key = None
    for i, (_, indent, body) in enumerate(step):
        if i == 0 or indent == step[0][1] + 2:
            name, _, value = (body[2:] if i == 0 else body).partition(":")
            key = name.strip(" '\"")
            fields[key] = [value.strip(" '\"")]
        elif key:
            fields[key].append(body)
    return {key: "\n".join(values) for key, values in fields.items()}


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
    props = list(_blocks(job[1:]))
    permissions = next((_text(p) for p in props if _key(p[0]) == "permissions"), None)
    write = inherited_write if permissions is None else bool(_WRITE.search(permissions))
    privileged = write or inherited_secret or bool(_SECRET.search(_text(job)))
    source = None
    executed = False
    for step in _steps(job[1:]):
        fields = _step_fields(step)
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


def inspect_workflow(lines):
    sections = {_key(b[0]): b for b in _blocks(list(_records(lines)))}
    trigger = _text(sections.get("on", []))
    if not re.search(r"\b(?:workflow_run|pull_request_target)\b", trigger):
        return
    write = bool(_WRITE.search(_text(sections.get("permissions", []))))
    env_privileged = bool(_SECRET.search(_text(sections.get("env", []))))
    for job in _blocks(sections.get("jobs", [])[1:]):
        yield from _job_findings(job, write, env_privileged)
