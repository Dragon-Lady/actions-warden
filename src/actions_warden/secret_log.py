"""Track likely hex disclosure within an inline step, without evaluating code."""

import re
from collections import ChainMap

from . import workflow

_SECRET = re.compile(r"\$\{\{[^{}\n]*?\bsecrets\s*[.\[]")
_BINDING = re.compile(r"""(?:^|[,{\n])\s*['"]?([a-z_]\w*)['"]?\s*:""")
_ASSIGN = re.compile(r"^(?:(?:export|local|const|let|var)\s+)?([a-z_]\w*)\s*=(?!=)")
_SELECT = re.compile(r"^for\s+([a-z_]\w*)\s+in\s+(.+)")
_ENV_EXPR = re.compile(r"\$\{\{\s*env\.([a-z_]\w*)")
_REFERENCE = re.compile(
    r"""\$\{?([a-z_]\w*)"""
    r"""|\b(?:os\.environ\[|os\.getenv\(|process\.env\[)\s*['"]([a-z_]\w*)['"]"""
    r"""|\bprocess\.env\.([a-z_]\w*)"""
)
_WORD = re.compile(r"(?<![.\w])[a-z_]\w*\b")
_INDIRECT = re.compile(r"\$\{!([a-z_]\w*)\}")
_SINGLE = re.compile(r"'[^'\n]*'")
_LITERAL = re.compile(r"""'[^'\n]*'|"[^"\n]*" """, re.X)
_HEX = re.compile(r"""\.hex\s*\(|\bhexlify\s*\(|\.tostring\(\s*hex\s*\)""")
_PIPE = re.compile(r"\|\s*(?:[^\s|;]*/)?(?:x" + r"xd\b|hex" + r"dump\b|od\b[^|;]*?x[1248]?\b)")
_PRINT = re.compile(r"^(?:\w+_log|print|console\.log|logging\.\w+|logger\.\w+)\s*\(")
_OUTPUT = re.compile(r"^(?:echo|printf|write-host|write-output)\s+")
_REDIRECT = re.compile(r"(?<![=>])>(?![&=])|\bfile\s*=")
_SUMMARY = re.compile(r"\|\s*(?:wc|sha\d+sum|md5sum)\b")
_SECRET_VALUE = 1
_HEX_VALUE = 2


def _environment(value):
    """Record overrides too, so a public binding can shadow a secret."""
    entries = list(_BINDING.finditer(value))
    result = {}
    for i, match in enumerate(entries):
        end = entries[i + 1].start() if i + 1 < len(entries) else len(value)
        result[match[1]] = _SECRET_VALUE if _SECRET.search(value, match.end(), end) else 0
    return result


def _env_field(rows):
    if not rows:
        return {}
    return _environment(workflow.text(rows).partition(":")[2])


def _flow(value, state, selectors, scripting):
    """Propagate references and simple aliases, ignoring quoted examples."""
    level = _SECRET_VALUE if _SECRET.search(value) else 0
    # Workflow interpolation occurs before shell quoting.
    for name in _ENV_EXPR.findall(value):
        level = max(level, state.get(name, 0))
    if not scripting:
        value = _SINGLE.sub("", value)
    for match in _REFERENCE.finditer(value):
        level = max(level, state.get(match[match.lastindex], 0))
    if any(name in selectors for name in _INDIRECT.findall(value)):
        level = max(level, _SECRET_VALUE)

    if scripting:
        # Keep the encoding argument, but discard other literal strings.
        value = value.replace("'hex'", "hex").replace('"hex"', "hex")
        value = _LITERAL.sub("", value)
        for name in _WORD.findall(value):
            level = max(level, state.get(name, 0))
    if not level or _SUMMARY.search(value):
        return 0
    if _PIPE.search(value) or _HEX.search(value):
        return _HEX_VALUE
    return level


def _logged_line(rows, env):
    # Local assignments never carry over to another step.
    state = env.new_child()
    selectors = set()
    for number, _, line in rows:
        selector = _SELECT.match(line)
        if selector:
            # Loop names alone are public. Only indirect reads use their values.
            selectors.discard(selector[1])
            if any(state.get(name) for name in _WORD.findall(selector[2])):
                selectors.add(selector[1])
            continue
        assignment = _ASSIGN.match(line)
        value = line[assignment.end():].strip() if assignment else line
        printing = _PRINT.match(value)
        pipeline = _PIPE.search(value)
        if not (assignment or printing or pipeline or _OUTPUT.match(value)):
            continue
        scripting = bool(printing or (assignment and not pipeline and "$" not in value))
        level = _flow(value, state, selectors, scripting)
        if assignment:
            state[assignment[1]] = level
        elif level == _HEX_VALUE and not _REDIRECT.search(value) and "::add-mask::" not in value:
            return number
    return None


def inspect(sections):
    """Yield at most one output location per step. Never return source text."""
    inherited = _env_field(sections.get("env"))
    jobs = list(workflow.blocks(sections.get("jobs", [])[1:]))
    if "runs" in sections:
        jobs.append(sections["runs"])
    for job in jobs:
        fields = {workflow.key(b[0]): b for b in workflow.blocks(job[1:])}
        env = ChainMap(_env_field(fields.get("env")), inherited)
        for step in workflow.steps(job[1:]):
            props = workflow.step_fields(step)
            if "run" not in props:
                continue
            local = _environment(workflow.text(props.get("env", [])))
            line = _logged_line(props["run"], env.new_child(local))
            if line is not None:
                yield line
