# Coding Guidelines

General engineering rules for this repository. Keep these in mind when
planning, implementing, reviewing, or committing code.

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

## 6. Verify Changes End-to-End — Non-Negotiable

You MUST run a happy-path end-to-end test for every CLI command, new
feature, or behavioral change you implement. This is not optional and
unit tests are not a substitute.

Rules:
- before you claim a task is done, identify at least one realistic
  happy-path scenario and actually execute it — invoke the binary, hit
  the endpoint, trigger the flow, drive the UI — against real inputs
- inspect the observable result: stdout, stderr, exit code, files
  written, DB state, HTTP response, logs
- confirm the result matches the intended behavior; if it does not,
  fix the root cause and re-run until it does
- never report "done" based on "the code compiles" or "unit tests pass"
  alone — a green unit suite has repeatedly hidden real bugs
- if the happy path touches an external service you cannot invoke
  (production, paid API, etc.), state that explicitly and exercise the
  closest local equivalent you can
- if you discover a failure while verifying, debug and fix it yourself
  rather than handing a broken implementation back to the user
- after the E2E verification, clean up any throwaway resources you
  created for the test: temp tasks, worktrees, branches, draft PRs,
  cloud resources, DB rows, files, etc. Do not leave test artifacts
  lying around for the user to discover and clean up later. If a
  resource cannot be safely auto-deleted (e.g., closing a PR on a
  shared repo), explicitly tell the user what is still there and
  how to remove it.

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
