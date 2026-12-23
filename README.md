# Actions Warden

Read-only auditor for risky or injected GitHub Actions workflow config.

**Current release: `0.1.10`**

After the 2026 wave of repository-theft attacks, a common post-compromise move
is: steal a token, then inject or tamper with a repo's `.github/workflows/` so
CI exfiltrates secrets or runs attacker code. Actions Warden scans those workflow
files for the patterns that enable it.

It does not execute workflows, contact GitHub, modify files, or prove a pipeline
is safe. No telemetry, no data storage, no automatic remediation — alerts only.

Part of the Dragon Lady open security kit used alongside package/host scanners
during the August 2026 npm/keyv (ChainDrop / Shai-Hulud) emergency tooling
updates: when tokens may have been stolen, also audit CI workflows.

## Python publishing checks in development

A high finding points to a Python build in the same job as a recognized
publisher with ID token permission. Build without that permission, review the
artifacts, and let a separate job publish them. A medium finding asks for
review if the publisher has no identifiable fixed environment.

Checks cover common block-style steps including folded uv commands, Python
build and Twine commands, and the PyPA publishing action. Permissions on a job
replace the workflow default. Wrappers, aliases, expressions and reusable
workflows can require manual review. A named environment does not establish
that a reviewer or tag policy exists. Check those settings separately.

These checks flag workflow design. The same result can occur before and after
a malicious source change. Inspect package changes separately before release.
See the [PyMilvus incident](https://socket.dev/blog/pymilvus-compromise).

## Encoded secret logging in 0.1.10

A high finding points to the first likely output of a hex-encoded secret in
an inline run step. The check follows common environment bindings from the
workflow, job and step, including local overrides, simple assignments and
indirect shell reads. It also checks inline steps in composite actions.
Review the reported line and its inputs before running the job. If this rule
fires, workflow findings for that file omit source snippets.

This is a text heuristic for common block-style YAML and line-oriented
commands. It cannot evaluate conditions, follow arbitrary code, inspect logs
or determine whether a value was transmitted. Other encodings, complex shell
syntax and external scripts may need manual review.

## Fork builds and artifacts

Version 0.1.9 checks step order within each job in block-style
`workflow_run` and `pull_request_target` workflows. A dynamic checkout
of a contributor revision or an artifact download followed by a common
build command or local action merits review. A secret reference or write
scope raises the finding to high. A later upload gets a separate reminder
to inspect which files could become public. Findings omit command text.
The check also reads multiline checkout inputs and event lists whose
dashes align with the `on` key.

This heuristic does not resolve aliases, evaluate conditions, trace files
through scripts or infer repository settings. A download followed by a
build does not establish that the build used the artifact. Review dynamic
outputs, trust checks and effective permissions manually.
See [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use)
and [the incident report](https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack).

## Install

```sh
pipx install actions-warden
# or
pip install actions-warden
# upgrade:
pipx upgrade actions-warden
# or: pip install -U actions-warden
```

Python 3.9+. No runtime dependencies.

## Usage

```sh
actions-warden --version
actions-warden /path/to/repo
actions-warden /path/to/repo --json
actions-warden /path/to/repo --report report.json
```

It scans `.github/workflows/*.yml|*.yaml`, composite `action.yml|action.yaml`,
`package.json` scripts, and `.sh` files. You can also point it at one of those
files. Dependency, build, and Git object directories remain outside the scan.

Version 0.1.6 adds local checks for **wfx-loot**, including the npm-script
delivery path that can run without a workflow change. See the
[campaign response guide](docs/wfx-loot.md) for history checks and response limits.
Version 0.1.7 fixes hidden-helper detection with adjacent redirection and stops
quoted or commented examples from creating false command boundaries.

Exit codes:

- `0`: no blocking workflow risks found
- `1`: usage/runtime error or incomplete scan
- `2`: blocking workflow risks found (suitable as a CI gate)

Missing or unsupported targets fail explicitly. Unreadable files/directories,
invalid text, and candidate size limits set `coverage.complete: false` with
path/reason entries in `coverage.errors`. Blocking findings still return 2;
otherwise incomplete scans return 1, never 0. Completeness covers only the
scanner's selected file types and directory policy, not every repository file.

`--report` creates a new report exclusively (mode 0600 on POSIX). Existing
files, symlinks and hard links are refused, including aliases of scanned inputs.
Write failures return 1; a partial newly created report may remain and must not
be treated as a successful result. Choose a fresh output path for each run.

## What It Flags

| Rule | Severity | What it catches |
|------|----------|-----------------|
| `secret-exfiltration` | critical | a secret reference alongside an outbound network command |
| `workflow-encoded-secret-log` | high | likely output of a hex-encoded secret in the same run step |
| `bulk-secret-context` | high | serialization of the whole secrets context, including `toJSON(secrets)` |
| `wfx-payload-markers` | critical | combined payload configuration/staging markers in workflows or shell scripts, including configurations with no callback address |
| `wfx-callback-indicator` | high | a reported campaign address alongside a callback or network command |
| `wfx-npm-hidden-helper` | high | an npm script invokes a hidden `.ci-xxxxxx.sh` helper matching the reported filename pattern |
| `untrusted-input-injection` | high | attacker-controllable `github.event.*` / `head_ref` interpolated into the workflow (shell injection in run steps) |
| `remote-code-in-run` | high | a downloaded script piped straight into a shell |
| `pull-request-target-head-checkout` | high | `pull_request_target` running with secrets while checking out PR-controlled code ("pwn request") |
| `checkout-unsafe-pr-opt-out` | high | `actions/checkout` explicitly setting `allow-unsafe-pr-checkout` on privileged PR-adjacent triggers |
| `self-hosted-on-untrusted` | medium | self-hosted runner reachable by external pull requests |
| `permissions-write-all` | medium | `write-all` token permissions |
| `oidc-with-write` | medium | OIDC `id-token: write` combined with `contents: write` |
| `deployment-trigger-review` | medium | workflows triggered by `deployment` / `deployment_status` that need GitHub workflow execution protections reviewed |
| `deployment-trigger-privileged` | high | deployment-triggered workflows that also reference secrets, OIDC, or write permissions |
| `unpinned-action` | low | third-party action pinned to a mutable tag/branch instead of a commit SHA |
| `hijacked-actions-cool-tag` | critical | `actions-cool/issues-helper` or `actions-cool/maintain-one-comment` on a tag, branch, or the known hijacked commit. Stop using the tag. Do not revoke tokens until the monitor and wiper are understood |
| `memtensor-sckit-stage0` | critical | workflow text contains both `sckit` and `stage0`. Treat the runner and publish tokens as exposed. Do not run the step. Notify-only |

The rules are conservative. A finding means "review this workflow," not "this
repo is compromised."

GitHub announced safer `actions/checkout@v7` defaults for common
`pull_request_target` pwn-request patterns on 2026-06-18, with supported major
tag backports planned for 2026-07-16. Workflows pinned to a minor, patch, or
full SHA need an explicit upgrade to receive that behavior, and any
`allow-unsafe-pr-checkout` opt-out should be treated as a deliberate high-risk
review item.

GitHub's workflow execution protections public preview also lets organizations
restrict which actors and event types can trigger workflows. Treat
`deployment` / `deployment_status` workflows as review items, and treat
deployment-triggered workflows that use secrets, OIDC, or write permissions as
blocked until the repository or organization restricts that trigger.

## Why text-based, not YAML-parsed

A hostile workflow can be written to parse in surprising ways. Actions Warden
inspects what is actually on disk rather than a parser's normalized view, and
stays dependency-free. The tradeoff is coarser context: some `file_all` rules
flag co-occurrence within a file rather than within a single job.

## Scope Limits

This is a narrow CI/CD source scanner. It does not scan installed dependencies or packages
(see a dependency/supply-chain scanner for that), does not resolve reusable or
remote workflows, and will not catch every possible injection or obfuscated
payload.

The new shell and npm checks are structural heuristics, not shell execution or
a full shell parser. A filename match needs review; it does not establish theft.
The scanner does not fetch Git history or query GitHub, cloud accounts, or past
network traffic. A clean current tree cannot clear a reverted attack. Skipped
candidate symlinks, malformed package metadata, and unreadable/oversized
candidates produce incomplete coverage rather than a successful clean result.
