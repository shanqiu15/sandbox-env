# Test plan

## Canonical test command

```bash
uv run pytest packages/code_execution_tool/tests/
```

Run from the repository root. `pytest` is declared under
`[dependency-groups] dev` in the root `pyproject.toml`, so `uv run pytest` is
authoritative — do not rely on a globally installed pytest.

Verbose iteration during development:

```bash
uv run pytest packages/code_execution_tool/tests/ -xvs --tb=short
```

Single-file / single-test examples:

```bash
uv run pytest packages/code_execution_tool/tests/test_profile.py
uv run pytest packages/code_execution_tool/tests/test_proxy.py::TestProxy::test_allowlisted_host_passes
```

## Pass/fail interpretation

- **Exit code 0** → pass. Any non-zero exit code → fail; the last block of
  pytest output (the `FAILED ...` summary lines and the short traceback
  above each) identifies the offending tests.
- A passing run ends with a green `N passed in Xs` line. A `warnings`
  summary is fine and does not fail the suite.
- Tests that require a specific backend (Seatbelt on macOS, bwrap on Linux,
  Docker running) must `pytest.mark.skipif` when the backend is unavailable.
  `skipped` counts in the summary are acceptable — `failed` and `errors` are
  not.

## Setup

```bash
uv sync
```

Run once after cloning / pulling, and any time `pyproject.toml` or
`uv.lock` changes. `uv sync` installs the workspace in editable mode and
makes the `code-exec` console script available via `uv run code-exec`.

No other setup is required. Docker must be running only if you want the
Docker-tier tests to execute instead of skip; the rest of the suite does
not depend on it.

## Lint / type-check

The repository does not currently define a lint or type-check command in
`pyproject.toml`. If one is added during this work, document it here and
add it to the canonical command list above. Until then, pytest is the only
automated gate.

## Per-CLAUDE-md §6 manual verification

Every story's acceptance criteria include at least one manual smoke step.
Run them after pytest passes and confirm the observable result matches the
criterion. Typical invocations:

```bash
# Tier availability sanity
uv run code-exec check

# Trivial python through the default tier
echo 'print("hi")' | uv run code-exec run --language python

# Merged policy dump (US-009)
uv run code-exec print-policy

# Streaming wrap (US-007)
uv run code-exec wrap -- bash -c 'for i in 1 2 3; do echo $i; sleep 0.3; done'
```

Inspect the JSON envelope fields (`ok`, `exit_code`, `execution_id`,
`log_path`, `tier`, and, on failure, `error.code` / `error.denials` /
`error.suggested_profile_patch`) and confirm they match the story's
expected shape before marking the story done.
