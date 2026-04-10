# Plan: quick log verification test

## Summary

The goal is a small, focused task: add a "quick log verification" test that
confirms the `code-exec` CLI correctly captures and emits process stdout and
stderr into its JSON envelope. This exercises the end-to-end log pipeline
(child process output → `SandboxResult` → `format_result` JSON) with minimal
surface area.

## Approach

Add a single new E2E test file (or extend `test_e2e.py`) that runs
`code-exec run` against a trivial Python snippet which prints distinct
markers to stdout and stderr, then parses the JSON envelope and asserts
both streams were captured correctly and separately. Keep it Tier 1 so it
runs on any platform without seatbelt/bwrap/docker prerequisites.

This is intentionally narrow — it is a smoke test for log capture, not a
rewrite of logging infrastructure. No source code changes are expected;
if the test reveals a real bug, fix it, otherwise ship the test only.

## Constraints

- Do **not** refactor the tier modules or service layer.
- Do **not** introduce a new logging framework, log file, or log level flag.
- Do **not** add platform-specific tests — Tier 1 only, so it runs everywhere.
- Keep changes confined to `packages/code_execution_tool/tests/`.
- Follow existing test conventions (`run_code_exec()` helper, JSON envelope
  assertions, no substring matching on raw stdout).

## Dependencies

- US-001 (baseline green suite) must pass before adding new tests, to confirm
  a clean starting point.
- US-002 depends on US-001.
- US-003 depends on US-002.

## Risks

- **Risk**: stdout/stderr interleaving on some platforms may cause flaky
  assertions. **Mitigation**: assert on each stream independently; do not
  assume ordering between them.
- **Risk**: the test accidentally depends on a higher tier being available.
  **Mitigation**: explicitly pass `--tier os` (Tier 1) so no sandbox backend
  is required.
- **Risk**: trailing newlines or encoding differences between platforms.
  **Mitigation**: use `.strip()` or `in` membership checks on decoded text.
