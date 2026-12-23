"""Shared block-style workflow records with original line numbers."""


def records(lines):
    for number, raw in enumerate(lines, 1):
        body = raw.strip()
        if body and not body.startswith("#"):
            yield number, len(raw) - len(raw.lstrip()), body.split(" #", 1)[0].lower()


def blocks(records, sequence=False):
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


def key(row):
    return row[2].partition(":")[0].strip(" '\"")


def text(rows):
    return "\n".join(row[2] for row in rows)


def steps(rows):
    # A step list may be at the same indentation as its 'steps' key.
    if not rows:
        return
    level = min(row[1] for row in rows)
    start = None
    for i, row in enumerate(rows):
        if row[1] == level and not row[2].startswith("- "):
            if start is not None:
                yield from blocks(rows[start:i], sequence=True)
                return
            if key(row) == "steps":
                start = i + 1
    if start is not None:
        yield from blocks(rows[start:], sequence=True)


def sections(lines):
    return {key(b[0]): b for b in blocks(list(records(lines)))}


def step_fields(step):
    # Only direct step keys count. Text in a shell block cannot start a step.
    fields = {}
    current = None
    for i, (number, indent, body) in enumerate(step):
        if i == 0 or indent == step[0][1] + 2:
            name, _, value = (body[2:] if i == 0 else body).partition(":")
            current = name.strip(" '\"")
            fields[current] = [(number, indent, value.strip(" '\""))]
        elif current:
            fields[current].append((number, indent, body))
    return fields
