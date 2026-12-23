# Changelog

## 0.1.11 — 2026-12-22

- Flag Python package builds and publishing in a single OIDC-enabled job.
  Review publishers with no identifiable fixed environment.
- Check the release commit and package initializer before import. Compare
  distributed Python modules with Git and separate private scanning from builds.

## 0.1.10 — 2026-12-22

- Detect likely hex-encoded secret output in inline workflow and composite steps.
- Keep variable tracking step-local and omit workflow evidence snippets for affected files.

## 0.1.9 — 2026-12-20

- Detect fork builds when the checkout revision spans multiple YAML lines.
  Keep unrelated checkout inputs separate from the revision.
- Recognize workflow event lists whose dashes align with the `on` key.
  Ordinary push and pull request workflows keep their existing behavior.

## 0.1.8 — 2026-12-20

- Review ordered checkout, artifact and build steps within individual jobs.
- Escalate when the job references secrets or has a write scope. Keep the
  new evidence limited to rule descriptions and line numbers.

## 0.1.7

- Recognize hidden npm helpers followed immediately by shell redirection,
  including quoted helper filenames.
- Respect quotes, comments and escaped separators when locating helper commands;
  preserve detection inside active command substitutions.
- Add scanner and CLI regression coverage for missed helpers, inert examples,
  source preservation and source-text omission. These are detection accuracy
  fixes, not evidence that any scanned repository was compromised.

## 0.1.6

- Inspect npm scripts and shell files for wfx-loot delivery and payload markers,
  including marker combinations without callback addresses.
- Flag bulk secret-context exports and cover those exports in the existing
  secret/network co-occurrence rule.
- Preserve incomplete coverage for malformed manifests and skipped symlinks;
  reject unsupported single-file targets explicitly.
- Add inert positive and negative regression fixtures and historical-response
  guidance. Static findings do not prove execution or credential theft.
- Disable persisted checkout credentials in the test job and use Push Guard
  0.4.4 for distribution checks.
