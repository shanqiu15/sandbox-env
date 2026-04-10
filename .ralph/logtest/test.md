# Test plan — per-task log

## Setup

From the repo root (`/Users/haochen/workspace/ralph-worktrees/logtest`):

```bash
uv sync
```

`uv` is the canonical package manager for this workspace (see
`.claude/CLAUDE.md` §0.4). Do not `pip install` anything.

## Primary test command

```bash
uv run pytest
```

Run from the repo root. This picks up the workspace config in
`pyproject.toml` and discovers every test under
`packages/code_execution_tool/tests/`.

### Per-story subset commands

- US-001:
  `uv run pytest packages/code_execution_tool/tests/test_task_log.py -q`
- US-002:
  `uv run pytest packages/code_execution_tool/tests/test_service.py packages/code_execution_tool/tests/test_models.py -q`
- US-003:
  `uv run pytest packages/code_execution_tool/tests/test_cli.py -q`
- US-004:
  `uv run pytest packages/code_execution_tool/tests/test_e2e.py -q`

### Verbose debugging

```bash
uv run pytest -xvs --tb=short
```

## Lint / type check

The repository does not currently declare a `ruff`, `mypy`, or
`pyright` configuration in `pyproject.toml`. **Do not** invent a lint
command. If the implementer wants stricter checks they may run
`uv run python -c "import code_execution_tool"` as a smoke import —
otherwise the test suite is the gate.

## How to interpret pass/fail

- `uv run pytest` exit code **0** = pass. Any non-zero exit = fail.
- On failure, pytest prints a summary section starting with
  `=========================== short test summary info`. The lines
  under `FAILED` name the tests that must be fixed.
- For US-004 specifically: if the E2E test fails with a JSONDecodeError
  when parsing the log file, the service-level writer is almost
  certainly writing a partial line (no trailing newline or concurrent
  interleave). Check `append_task_log()` in
  `packages/code_execution_tool/src/code_execution_tool/task_log.py`.
- For US-002: if `test_service.py` fails with `FileNotFoundError` on
  the log file, the writer is probably not creating parent directories
  before opening the file in append mode.

## Manual smoke (required by CLAUDE.md §6 "verify end-to-end")

After all stories land, run these from the repo root and inspect the
output yourself:

```bash
# 1. Availability check still works
uv run code-exec check

# 2. Happy path writes a log record
TMP=$(mktemp -d)
echo 'print("hi")' | uv run code-exec run --language python --log-file "$TMP/tasks.jsonl"
cat "$TMP/tasks.jsonl"
#  -> exactly one line of JSON with task_id, sandbox_type, exit_code=0, duration_ms>=0

# 3. --no-log disables logging
echo 'print("hi")' | uv run code-exec run --language python --no-log --log-file "$TMP/ignored.jsonl"
#  -> should fail with INVALID_INPUT error envelope on stdout

echo 'print("hi")' | uv run code-exec run --language python --no-log
test ! -f "$TMP/ignored.jsonl" && echo "OK: --no-log suppressed log"
```

Confirm the JSON envelope emitted on stdout still has the same shape
as before (`ok`, `exit_code`, `sandbox_type`, `stdout`, `stderr`) —
logging is a side file and must not change stdout.
