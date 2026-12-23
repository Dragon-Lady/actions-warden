"""Inert text only. Never run a workflow or use credential values."""
import json
from textwrap import indent

import pytest

from actions_warden import cli, scan_target, scan_workflow_text

KIND = "workflow-encoded-secret-log"
CANARY = "PRIVATE_FIXTURE_ALIAS"
EXPR = "$" + "{{ secrets." + CANARY + " }}"
ENV = "env:\n  FIXTURE: " + EXPR
LOG = "placeholder_log(" + "FIXTURE." + "hex())"


def workflow(steps, top="", job=""):
    return (top + "\non: push\njobs:\n  sample:\n    runs-on: ubuntu-latest\n"
            + indent(job, "    ") + "\n    steps:\n" + indent(steps, "      ") + "\n")


def hits(text):
    findings = []
    scan_workflow_text("ci.yml", text, findings)
    return [item for item in findings if item["type"] == KIND]


def test_original_missed_diagnostic(tmp_path, capsys):
    source = workflow("- " + ENV.replace("\n", "\n  ") + "\n  run: |\n    " + LOG)
    path = tmp_path / "ci.yml"
    path.write_text(source)
    report = scan_target(path)
    assert report["risk"] == "blocked" and report["coverage"]["complete"]
    finding, = report["findings"]
    assert finding["type"] == KIND
    assert finding["severity"] == "high"
    assert finding["line"] == source.splitlines().index("          " + LOG) + 1
    assert finding["evidence"] == ""
    for args in ([], ["--json"]):
        assert cli.main([str(path)] + args) == 2
        output = capsys.readouterr().out
        assert KIND in output
        for value in (LOG, CANARY, "FIXTURE"):
            assert value not in output and value not in json.dumps(report)
    assert path.read_text() == source


@pytest.mark.parametrize("command", [
    LOG, "print(" + EXPR + ".hex())",
    "print(os.environ['FIXTURE']." + "encode().hex())",
    "console.log(Buffer.from(process.env.FIXTURE)." + "toString('hex'))",
    "echo " + "$FIXTURE | " + "xx" + "d -p",
    "printf example " + "$" + "{FIXTURE} | " + "o" + "d -An -t x1",
    "echo " + EXPR + " | " + "hex" + "dump -C",
])
@pytest.mark.parametrize("level", ["top", "job", "step"])
def test_scopes(command, level):
    step = "- run: " + command
    if level == "step":
        step += "\n" + indent(ENV, "  ")
    text = workflow(step, **({} if level == "step" else {level: ENV}))
    assert len(hits(text)) == 1


@pytest.mark.parametrize("marker", ["|-", ">", ">+", "|"])
def test_indirect_selection_and_chunk_output(marker):
    # Fragments model data dependencies, with inert placeholders in place of commands.
    lines = [
        "for field in S_EXAMPLE OTHER", "value=" + "$" + "{!field}",
        "converted=placeholder " + "$value | " + "o" + "d -An -tx1",
        "part=" + "$" + "{converted:0:2}", "echo " + "$part",
    ]
    env = "env:\n  S_EXAMPLE: >-\n    " + EXPR
    source = workflow("- name: example\n  run: " + marker + "\n" + indent("\n".join(lines), "    "), job=env)
    item, = hits(source)
    assert item["line"] == len(source.splitlines())


def test_inline_mapping_brackets_and_unindented_list():
    secret = "$" + "{{ secrets['" + CANARY + "'] }}"
    steps = "- 'env': {PUBLIC: sample, FIXTURE: " + secret + "}\n  'run': '" + LOG + "'"
    assert len(hits("jobs:\n  sample:\n    steps:\n" + indent(steps, "    "))) == 1


@pytest.mark.parametrize("body", [
    "echo OK", "print(OTHER.hex())", "print(FIXTURE_SUFFIX.hex())",
    "print(FIXTURE.hexdigest())", "print(len(FIXTURE))",
    "print('FIXTURE.hex()')", "# " + LOG, "echo example # " + LOG,
    "print('example')\nencoded = FIXTURE.hex()", "encoded = FIXTURE.hex()\nprint(unrelated)",
    "encoded = FIXTURE.hex()\nencoded = 0\nprint(encoded)",
    "echo '$FIXTURE' | " + "xx" + "d", "echo $FIXTURE | " + "xx" + "d -p > output",
    "echo $FIXTURE | sha256sum", "echo $FIXTURE\n" + "xx" + "d public.bin",
])
def test_no_log_flow(body):
    assert hits(workflow("- run: |\n" + indent(body, "    "), job=ENV)) == []


def test_no_cross_step_or_job_association():
    first = workflow("- run: echo ordinary\n" + indent(ENV, "  ") + "\n- run: " + LOG)
    second = workflow("- run: echo ordinary", job=ENV)
    assert not hits(first)
    assert not hits(second + "  other:\n    steps:\n      - run: " + LOG)
    assert not hits(workflow("- name: " + LOG + "\n  run: echo OK", top=ENV))


def test_shadowing_and_comments():
    assert not hits(workflow("- run: " + LOG, top=ENV, job="env: {FIXTURE: public}"))
    assert not hits(workflow("- run: " + LOG + "\n  env:\n    FIXTURE: public", job=ENV))
    assert not hits(workflow("- run: " + LOG, top="env:\n  FIXTURE: public # " + EXPR))


def test_alias_log_and_line_numbers():
    steps = "- run: |\n    encoded = FIXTURE.hex()\n    # ignored\n    print(encoded)"
    text = workflow(steps, top=ENV)
    item, = hits(text)
    assert item["line"] == len(text.splitlines())


@pytest.mark.parametrize("body", [
    "for name in FIXTURE OTHER\n  echo $name | " + "xx" + "d",
    "print('FIXTURE.hex()', 123)",
    "print(FIXTURE, 'example.hex()')",
    "echo $FIXTURE | " + "xx" + "d -p | sha256sum",
    "echo $FIXTURE | " + "xx" + "d -p | wc -c",
    "echo 'example | " + "xx" + "d' $FIXTURE",
    "actual = FIXTURE.hex()\nprint('actual')",
    "print(FIXTURE.hex(), file=output)",
    "echo ::add-mask::" + "$FIXTURE | " + "xx" + "d",
    "echo OK\n# print(FIXTURE.hex())",
    "consume(FIXTURE.hex())",
])
def test_name_only_or_no_encoded_output(body):
    assert not hits(workflow("- run: |\n" + indent(body, "    "), job=ENV))


def test_inline_script_scope_and_reassignment():
    text = workflow("- run: |\n    value=os.getenv('FIXTURE')\n    alias=value.hex()\n    print(alias)", job=ENV)
    assert len(hits(text)) == 1
    assert not hits(text.replace("    print(alias)", "    alias='demo'\n    print(alias)"))


def test_composite_action():
    body = "runs:\n  using: composite\n  steps:\n    - run: " + LOG + "\n" + indent(ENV, "      ")
    assert len(hits(body)) == 1


def test_repeated_steps_have_distinct_locations():
    text = workflow(("- run: " + LOG + "\n") * 2, job=ENV)
    assert [i["line"] for i in hits(text)] == [
        i for i, line in enumerate(text.splitlines(), 1) if LOG in line
    ]


def test_overlapping_rule_does_not_reprint_input():
    other = "$" + "{{ github.event.issue.title }}"
    text = workflow("- run: print(" + EXPR + ".hex(), " + other + ")")
    found = []
    scan_workflow_text("ci.yml", text, found)
    assert {item["type"] for item in found} == {KIND, "workflow-script-injection"}
    assert CANARY not in json.dumps(found)


def test_job_local_expression_in_shell():
    env_ref = "$" + "{{ env.FIXTURE }}"
    text = workflow("- run: echo " + env_ref + " | " + "xx" + "d", job=ENV)
    assert len(hits(text)) == 1


def test_incomplete_input_does_not_hide_block(tmp_path, capsys):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "bad.yml").write_bytes(bytes([255]))
    (folder / "ci.yml").write_text(workflow("- run: " + LOG, job=ENV))
    assert cli.main([str(tmp_path), "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert not report["coverage"]["complete"]
    assert any(item["type"] == KIND for item in report["findings"])
