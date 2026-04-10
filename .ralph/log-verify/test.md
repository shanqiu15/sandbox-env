# Test & Verification Guide — log-verify

## Setup

This is a `uv` workspace. If dependencies are not yet installed:

```bash
uv sync
```

No other setup is required. Tier 1 (plain subprocess) is always
available, so the log verification tests do not need sandbox-exec,
bubblewrap, or Docker.

## Primary test command

Run the full code_execution_tool test suite:

```bash
uv run pytest packages/code_execution_tool/tests/ -q
```

Run just the E2E file where new tests are added:

```bash
uv run pytest packages/code_execution_tool/tests/test_e2e.py -q
```

Target the new log verification tests specifically (once added):

```bash
uv run pytest packages/code_execution_tool/tests/test_e2e.py -k log_verify -v
```

Run the entire workspace suite as a final gate:

```bash
uv run pytest -q
```

## Lint / type-check

The repository does not currently declare a lint or type-check command in
`pyproject.toml`. Skip this step unless one is added during the task.

## Smoke checks (manual verification of the feature under test)

```bash
# Tier availability probe — should print a JSON envelope with ok: true
uv run code-exec check

# Stdout capture smoke test — envelope.stdout should contain "hi"
echo 'print("hi")' | uv run code-exec run --language python --tier os

# Stderr capture smoke test — envelope.stderr should contain "bye"
echo 'import sys; sys.stderr.write("bye\n")' | uv run code-exec run --language python --tier os
```

For each smoke check, inspect the JSON envelope and confirm:

- `ok` is `true`
- `exit_code` is `0`
- `stdout` / `stderr` fields contain the expected markers in the expected
  stream (and NOT in the other stream)

## Interpreting results

- **Pass**: `pytest` exits with code `0`. The summary line shows the added
  log verification tests passing and no previously passing tests regressing.
- **Fail**: any non-zero exit code from `pytest`, or a smoke check where
  the JSON envelope has `ok: false`, a non-zero `exit_code`, or missing /
  cross-contaminated stream content.

When a failure occurs, prefer reading the parsed JSON envelope output
(`json.loads(result.stdout)`) over grepping raw stdout — per the repo's
testing conventions in `.claude/CLAUDE.md` §6.3.
