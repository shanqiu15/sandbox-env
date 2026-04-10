# Coding Guidelines

General engineering rules for this repository. Keep these in mind when
planning, implementing, reviewing, or committing code.

---

## 0. Repository Context

`sandbox-env` is a Python uv workspace that ships `code-exec`, a CLI
tool providing tiered OS-level process isolation for code executed by
LLM agents. Target Python is 3.12+.

### 0.1 Workspace layout

```
packages/
  cli_common/               shared helpers (exceptions, JSON envelope)
    src/cli_common/
      exceptions.py         ToolException base class
      output.py             format_result / format_error JSON envelope
  code_execution_tool/      the code-exec CLI
    src/code_execution_tool/
      cli.py                Typer app, entry point `code-exec`
      service.py            execute_sandboxed orchestration
      models.py             Pydantic SandboxPolicy / SandboxResult / SandboxTier
      errors.py             SandboxError + error codes
      path_security.py      deny/allow path validation
      command_classify.py   (defined, currently unused)
      tier1_process.py      Tier 1 — plain subprocess (fallback)
      tier2_seatbelt.py     Tier 2 — macOS sandbox-exec
      tier2_bwrap.py        Tier 2 — Linux bubblewrap
      tier3_docker.py       Tier 3 — Docker container
    tests/                  pytest suite (unit + E2E)
specs/                      design docs — authoritative design source
  initial_sandbox.md        original detailed design
  sandbox_env_parity.md     next iteration: Claude-Code parity upgrades
  ralph_harness_integration.md  downstream consumer spec
```

### 0.2 Architecture in one paragraph

`code-exec run` (in `cli.py`) parses flags into a `SandboxPolicy`
(`models.py`), delegates to `service.execute_sandboxed()`, which picks
a backend via `select_sandbox()` and dispatches to one of the tier
modules. Each tier module is responsible for translating the policy
into its native isolation primitive (a Seatbelt profile string, a
`bwrap` argv, or a `docker run` argv) and running the child process.
All output is returned as a `SandboxResult` and emitted as a JSON
envelope via `cli_common.output.format_result`. Errors flow through
`SandboxError` (subclass of `ToolException`) and are serialized by
`format_error`.

### 0.3 Design docs are authoritative

When implementing anything non-trivial, check `specs/` first. The
specs describe intended behavior, field semantics, and module
boundaries. If the code disagrees with a spec, flag it — don't
silently diverge. New features should reference the spec in their
commit message (see §7.2).

### 0.4 Tooling

- **Package manager**: `uv` (workspace mode). Root `pyproject.toml`
  declares the workspace; each package has its own `pyproject.toml`.
- **Entry point**: the `code-exec` console script is defined in
  `packages/code_execution_tool/pyproject.toml` under
  `[project.scripts]`.
- **Python**: 3.12+ required (enforced via `requires-python`).
- **Typing**: Pydantic v2 for data models, Typer for the CLI.

---

## 1. Core Principles

### 1.1 Agent-first interfaces
Code and tools should be easy for both humans and LLM agents to call
correctly.

Rules:
- prefer structured (e.g., JSON) input and output for tools and APIs
- keep commands and function signatures explicit and predictable
- avoid interactive prompts in non-interactive contexts
- avoid hidden side effects
- return structured, actionable errors
- make success and failure easy to parse programmatically

### 1.2 Clarity over cleverness
Write boring, obvious code.

Rules:
- prefer simple functions over elaborate abstractions
- prefer explicit control flow over magic
- avoid premature generalization
- avoid framework-heavy designs
- do not introduce indirection unless it removes real duplication

### 1.3 Deterministic behavior
Code should behave consistently for the same input.

Rules:
- validate all inputs
- avoid non-deterministic output ordering unless required
- sort output where appropriate
- make side effects explicit
- do not rely on ambient environment state unless documented

### 1.4 Small, composable units
Each module, package, or function should do one thing well.

Rules:
- one module = one cohesive responsibility
- keep boundaries between components clean
- shared generic code belongs in a dedicated shared module
- do not create giant "misc utils" dumping grounds

---

## 2. Naming

Rules:
- names must be short, descriptive, and capability-based
- use the language's idiomatic casing convention consistently
- avoid vague names like `utils`, `common`, `misc`, `helpers`
- public identifiers (commands, functions, types) should be stable and
  human-readable

---

## 3. Type Safety

### 3.1 Type annotations are required
All production code must use type annotations where the language
supports them.

Rules:
- annotate function parameters and returns
- annotate public attributes
- do not leave public interfaces untyped
- avoid escape hatches like `any` unless truly necessary

### 3.2 Validate external input at boundaries
Rules:
- parse all external structured input with a schema/validation layer
- never trust raw untyped input from users, files, or the network
- convert raw input into typed objects immediately
- internal code should operate on validated typed objects
- structured output should be emitted from typed models, not hand-built
  dictionaries

---

## 4. Error Handling

### 4.1 Use structured, intentional errors
Rules:
- expected operational failures must be handled
- define stable error codes or error types
- messages should be concise and specific
- include details that help the caller recover

Good error categories:
- `INVALID_INPUT`
- `NOT_FOUND`
- `PERMISSION_DENIED`
- `TIMEOUT`
- `COMMAND_FAILED`
- `INTERNAL_ERROR`

### 4.2 Never swallow exceptions silently
Rules:
- do not use bare `catch`/`except` that hides everything
- do not hide unexpected failures
- wrap expected failures cleanly
- convert unknown failures into safe, structured internal errors

### 4.3 Keep user-facing errors clean
Rules:
- do not dump raw stack traces to normal output
- do not leak secrets in error messages
- internal debug info may go to a debug log or stderr in debug mode

---

## 5. Security

### 5.1 Treat all inputs as untrusted
Rules:
- validate file paths
- validate command arguments
- validate URLs and network operations
- reject malformed or ambiguous inputs

### 5.2 Principle of least surprise
Rules:
- destructive actions must be explicit
- no hidden file writes
- no hidden network calls
- no hidden subprocess execution

### 5.3 Never hardcode secrets
Rules:
- secrets must come from environment variables or explicit config
- never commit credentials
- never log secrets or sensitive tokens

---

## 6. Testing

### 6.1 Test layout

Tests live in `packages/code_execution_tool/tests/`. Convention:

- `test_<module>.py` — unit tests for `src/code_execution_tool/<module>.py`
  (e.g. `test_models.py`, `test_service.py`, `test_path_security.py`).
- `test_tier{1,2_seatbelt,2_bwrap,3_docker}.py` — one file per tier
  backend. Platform-specific tests skip on the wrong OS (`pytest.mark.skipif`
  against `sys.platform`).
- `test_cli.py` — Typer CLI surface tests.
- `test_e2e.py` — end-to-end tests that spawn `python -m
  code_execution_tool.cli` as a real subprocess, parse its JSON output,
  and assert on exit codes + envelope shape. See the `run_code_exec()`
  helper at the top of `test_e2e.py` for the canonical invocation
  pattern.

### 6.2 Running tests

From the repository root:

```bash
# Full suite across the workspace
uv run pytest

# Just the code_execution_tool package
uv run pytest packages/code_execution_tool/tests/

# A single file or test
uv run pytest packages/code_execution_tool/tests/test_service.py
uv run pytest packages/code_execution_tool/tests/test_e2e.py::TestCheckE2E::test_check_returns_valid_json

# Verbose with short tracebacks (recommended during development)
uv run pytest -xvs --tb=short
```

`pytest` is declared in the root `pyproject.toml` under
`[dependency-groups] dev`, so `uv run pytest` is the canonical entry
point — do not rely on a globally installed pytest.

### 6.3 Writing new tests

Rules:
- Every new field on `SandboxPolicy` / `SandboxResult` needs a test in
  `test_models.py` covering its default, validation bounds, and
  serialization shape.
- Every new CLI flag needs a `test_cli.py` case asserting the flag
  maps correctly into the policy, and a `test_e2e.py` case asserting
  it works when invoked as a real subprocess.
- Every new tier change needs a case in the corresponding
  `test_tier*.py` file and, if it changes the public envelope, in
  `test_e2e.py`.
- Tests that exercise a real sandbox (Seatbelt/bwrap/Docker) must
  `skipif` when the backend is unavailable — never assume a Linux CI
  has bwrap or a macOS dev box has Docker running.
- Prefer assertions on the parsed JSON envelope (`json.loads(result.stdout)`)
  over substring matches on raw stdout.

### 6.4 Verify changes end-to-end

For each CLI command or new feature you build or change, exercise it
at least once after the implementation and confirm the execution
result meets the expectation. Unit tests are not a substitute —
actually run the code path, inspect its output, exit code, or
observable side effects, and fix anything that does not match the
intended behavior before moving on. Typical smoke checks for this
package:

```bash
# Sanity: tier availability
uv run code-exec check

# Run a trivial command through the default tier
echo 'print("hi")' | uv run code-exec run --language python

# Exercise the change you just made, whatever it is, with real flags
uv run code-exec run --tier os --command 'ls /tmp'
```

Then inspect the JSON envelope (`ok`, `exit_code`, `sandbox_type`,
`stdout`, `stderr`) and confirm it matches expectations.

---

## 7. Commit Messages

### 7.1 No AI attribution in commits
Do NOT include any AI attribution in commit messages.

Specifically, do not add lines like:
- `Co-Authored-By: Claude ...`
- `Co-Authored-By: ChatGPT ...`
- `Generated with ...`
- any similar AI-generated attribution line

### 7.2 Use Conventional Commits
Format: `<type>(scope): short imperative description`

Common types: `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `perf`.

If the change implements a design doc or spec, append a reference on a
trailing line, e.g. `refs: specs/<doc>.md`.

Examples:
- `feat(auth): add JWT refresh token endpoint`
- `fix(parser): handle empty input without panicking`
- `refactor(worktree): extract commit logic into helper`
- `docs(readme): document chat command`
