# Plan: code_execution_tool

## Summary

Build a Python CLI tool (`code-exec`) that executes code inside tiered sandboxes: Tier 1 (subprocess with limits), Tier 2 (macOS Seatbelt / Linux Bubblewrap), and Tier 3 (Docker). The tool is designed for LLM agents to run code safely without per-command permission prompts. The design spec in `specs/sandbox.md` is very detailed — this is an implementation job, not a design job.

## Approach

Build bottom-up: data models and errors first, then each tier in isolation order, then the service orchestration layer, then CLI. Each story produces working, tested code. The package uses `hatchling` for builds, `pydantic` for models, `typer` for CLI, and depends on a `cli-common` workspace package (which we must stub or create minimally).

**Key architectural decisions already made in the spec:**
- Package lives at `packages/code_execution_tool/` with `src/` layout
- Single entry point `execute_sandboxed()` in `service.py` delegates to tier backends
- Tiers stack: Tier 2 = OS sandbox + Tier 1 limits; Tier 3 = Docker + Tier 1 limits
- All config via env vars + CLI flags, no config files
- Output format is JSON `{"ok": true/false, "result": {...}}`

## Constraints

- **No daemon or persistent state** — each invocation is self-contained.
- **No seccomp/Landlock** — spec explicitly excludes these for simplicity.
- **Tier 2 seatbelt tests only run on macOS; bwrap tests only on Linux** — use `pytest.mark.skipif`.
- **Tier 3 tests require Docker** — skip when unavailable.
- **`cli-common` dependency** — the spec references this as a workspace dependency. We need to create a minimal stub for the `ToolException` base class and JSON output helpers, or inline it. The simplest approach: create a minimal `cli-common` package that provides `ToolException` and the JSON output wrapper.
- **No shell=True in tier backends** — commands are passed as lists. Only the CLI's `--command` mode wraps in `["bash", "-c", ...]`.

## Dependencies (story ordering)

```
US-001 (package scaffold + models + errors)
  ├── US-002 (path security)
  ├── US-003 (command classification)
  ├── US-004 (tier 1 process)
  │     └── US-005 (tier 2 seatbelt)
  │     └── US-006 (tier 2 bwrap)
  │     └── US-007 (tier 3 docker)
  │           └── US-008 (service layer)
  │                 └── US-009 (CLI)
  │                       └── US-010 (E2E tests)
```

US-002 and US-003 have no dependency on each other. US-005/006/007 depend on US-004 (since all tiers apply Tier 1 limits). US-008 depends on all tiers. US-009 depends on the service layer. US-010 is final integration.

## Risks

1. **`cli-common` doesn't exist** — The spec references it as a workspace dependency. The implementer should create a minimal `packages/cli_common/` with `ToolException` and JSON output formatting. Keep it tiny.
2. **Seatbelt policy correctness** — The `.sbpl` policy is tricky to debug. The implementer should write a test that actually runs `sandbox-exec` with the generated policy on macOS, not just check the string. If the policy has syntax errors, `sandbox-exec` gives unhelpful errors.
3. **bwrap availability in CI** — If CI runs on macOS, all bwrap tests will be skipped. This is fine per the spec (skipif markers), but the implementer should ensure at least Tier 1 and platform-native Tier 2 tests run.
4. **Docker daemon not running** — Tier 3 tests may fail if Docker Desktop isn't started. The `check_docker()` function handles this, but tests must use the skipif marker.
5. **Path security edge cases** — Symlink resolution must happen before sandbox policy generation. A symlink inside workspace pointing to `~/.ssh` could bypass protection. The spec handles this via `os.path.realpath()`, but tests should cover this scenario explicitly.
