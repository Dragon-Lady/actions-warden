from textwrap import indent

import pytest

from actions_warden.scanner import scan_workflow_text


def scan(steps, top="on: [workflow_run]", props=""):
    text = top + "\njobs:\n  build:\n" + indent(props, "    ") + "\n    steps:\n" + indent(steps, "      ")
    found = []
    scan_workflow_text("test.yml", text, found)
    return [f for f in found if f["type"].startswith("workflow-fork-build-")]


CHECKOUT = """- uses: actions/checkout@v7
  with:
    ref: ${{ github.event.workflow_run.head_sha }}
"""
DOWNLOAD = "- uses: actions/download-artifact@v4\n"
UPLOAD = "- uses: actions/upload-artifact@v4\n"
BUILD = "- run: npm test\n"
SECRET = "env:\n  SAMPLE: ${{ secrets.EXAMPLE }}"


@pytest.mark.parametrize("command", ["npm test", "uv pip install .", "make", "python -m build"])
def test_privileged_build(command):
    result = scan(CHECKOUT + "- run: |\n    " + command + "\n" + UPLOAD, props=SECRET)
    assert [f["severity"] for f in result] == ["high", "medium"]
    assert result[0]["type"].endswith("checkout")
    assert result[1]["type"].endswith("artifact-upload")
    assert result[0]["line"] < result[1]["line"]
    assert "example" not in str(result).lower()


def test_privilege_and_trigger_forms():
    top = "'on':\n  workflow_run:\n    types: [completed]\npermissions: {contents: write}"
    assert scan(CHECKOUT + BUILD, top)[0]["severity"] == "high"
    assert scan(CHECKOUT + BUILD, top, "permissions: {}")[0]["severity"] == "medium"
    assert scan(CHECKOUT + BUILD, top="on: push") == []
    assert scan(CHECKOUT + BUILD, top="on: pull_request # workflow_run") == []
    assert scan(CHECKOUT + BUILD, top="on: workflow_run\n" + SECRET)[0]["severity"] == "high"


def test_local_action_and_dynamic_ref():
    pr = CHECKOUT.replace("workflow_run.head_sha", "pull_request.head.sha")
    assert scan(pr + "- uses: ./", top="on: pull_request_target")
    via_output = CHECKOUT.replace("github.event.workflow_run.head_sha", "steps.meta.outputs.sha")
    assert scan(DOWNLOAD + via_output + BUILD)[0]["type"].endswith("checkout")


def test_artifact_order_and_job_isolation():
    assert scan(DOWNLOAD + BUILD, props=SECRET)[0]["type"].endswith("artifact")
    assert scan(BUILD + DOWNLOAD + UPLOAD, props=SECRET) == []
    assert scan(DOWNLOAD + "- run: echo npm test\n" + UPLOAD) == []
    assert scan(CHECKOUT.replace("github.event.workflow_run.head_sha", "github.sha") + BUILD) == []
    assert scan("# " + DOWNLOAD + BUILD) == []
    assert scan("- run: |\n    echo hello\n    - uses: actions/download-artifact@v4\n" + BUILD) == []
    text = "on: workflow_run\njobs:\n  one:\n    steps:\n" + indent(CHECKOUT, "      ")
    found = []
    scan_workflow_text("test.yml", text + "  two:\n    steps:\n      - run: npm test\n", found)
    assert not any("fork-build" in f["type"] for f in found)


def test_prior_job_metadata_and_quoted_keys():
    steps = """- name: get revision
  uses: 'actions/checkout@v7'
  with:
    ref: '${{ needs.parse_run_context.outputs.sha }}'
    repository: '${{ needs.parse_run_context.outputs.repository }}'
- name: verify
  run: 'npm run example'
  env:
    SAMPLE: ${{ secrets.EXAMPLE }}
"""
    result = scan(steps)
    assert len(result) == 1
    assert result[0]["type"] == "workflow-fork-build-checkout"
    assert result[0]["severity"] == "high"


@pytest.mark.parametrize("marker", [">-", "|", ">+", ""])
def test_multiline_checkout_selector(marker):
    steps = CHECKOUT.replace("ref: ", "ref: " + marker + "\n      ")
    assert scan(steps + BUILD, props=SECRET)[0]["severity"] == "high"
    unrelated = steps.replace("ref: ", "ref: >-\n      main\n    path: ")
    assert not scan(unrelated + BUILD, props=SECRET)


def test_indentless_event_sequence():
    assert scan(CHECKOUT + BUILD, top="on:\n- push\n- workflow_run")
    assert not scan(CHECKOUT + BUILD, top="on:\n- push\n- pull_request")
