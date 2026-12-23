# Sources

Detection rules are derived from public, defensive guidance and from the
behaviour described in 2026 GitHub repository-theft reporting:

- GitHub: Security hardening for GitHub Actions
  https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions
- Script-injection guidance (untrusted input in run steps), pinning actions to
  full commit SHAs, least-privilege `GITHUB_TOKEN`, and `pull_request_target`
  risks are all documented in that guide.
- GitHub changelog, 2026-06-18: `actions/checkout@v7` adds safer defaults for
  common `pull_request_target` pwn-request checkouts, supported major tags are
  scheduled for backport on 2026-07-16, and `allow-unsafe-pr-checkout` is the
  explicit opt-out marker.
- GitHub changelog, 2026-06-18: workflow execution protections entered public
  preview for controlling who and what can trigger workflows. Local scans cannot
  read the org/repo setting, so Actions Warden flags deployment-triggered
  workflows for review and blocks privileged deployment-triggered workflows
  until the setting is confirmed.
- Post-compromise workflow-injection behaviour (stolen PAT -> mass clone ->
  malicious workflow) is described in vendor analyses of the May 2026 GitHub
  internal-repository breach (tracked as TeamPCP / UNC6780) and related CI/CD
  malware writeups.

- SafeDep, Mini Shai-Hulud reinfection of actions-cool/issues-helper and
  actions-cool/maintain-one-comment. All published tags were still malicious
  as of late September 2026. https://safedep.io/mini-shai-hulud-reinfection-github-repositories
- Aikido, Socket, and SafeDep, MemTensor supplychain.local. A workflow that
  contains both sckit and stage0 is treated as the injected-workflow marker.

This project stores no malware payloads, no raw exfiltration one-liners, and no
secrets. Command-family markers are assembled from parts at runtime so the
repository does not ship copy-paste-ready attack strings.

The November 2026 wfx-loot additions use Aikido, GitGuardian and SafeDep primary
research. Exact source links, scope and response boundaries are recorded in
[the campaign guide](wfx-loot.md). These are dated static indicators, not a
claim that current-file scanning can rule out historical compromise.

## Encoded secret logging

- [SafeDep review of the Open Interpreter workflows](https://safedep.io/blog/open-interpreter-ci-secret-theft) describes individual secret values transformed before logging.
- [GitHub secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) explains why automatic redaction may miss transformed values.
