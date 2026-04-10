# Plan — per-task log + tests

## Summary

The goal is to add **per-task execution logging** to `code-exec`: every
call to `execute_sandboxed()` should emit one structured log record
describing the task (id, command, policy summary, sandbox chosen,
timing, exit, truncation, timeout). Logs must be written to a
deterministic on-disk location and fully covered by tests — unit tests
for the log writer and an end-to-end test that runs the CLI and
inspects the resulting log file.

## Approach

1. **Log record as a Pydantic model** (`TaskLogRecord`) in a new
   `task_log.py` module. Fields: `task_id` (uuid4 hex), `timestamp`
   (ISO-8601 UTC, from `datetime.now(timezone.utc)`), `command`
   (list[str]), `workspace`, `requested_tier`, `sandbox_type`,
   `exit_code`, `success`, `timed_out`, `truncated`, `duration_ms`,
   `stdout_bytes`, `stderr_bytes`. Serialized via `model_dump_json()`
   — no hand-built dicts (CLAUDE.md §3.2).

2. **Log sink = JSON-lines file**, one record per line. Default path:
   `$CODE_EXEC_LOG_DIR/tasks.jsonl` → falls back to
   `$XDG_STATE_HOME/code-exec/tasks.jsonl` → falls back to
   `~/.local/state/code-exec/tasks.jsonl`. Resolution lives in a pure
   function `resolve_log_path()` for easy testing.

3. **Writer** = `append_task_log(record, path)` — opens the file in
   append mode with a short `fcntl.flock` (posix only) so concurrent
   CLI invocations do not interleave partial lines. Creates parent
   directory if missing. Never raises to the caller: if logging fails,
   emit a one-line warning to stderr and continue (logging must not
   break execution — CLAUDE.md §4.2 still satisfied because we wrap
   the specific IO exceptions, not bare `except`).

4. **Integration** in `service.execute_sandboxed()`: wrap the existing
   subprocess section with `time.monotonic()` to measure duration, then
   build a `TaskLogRecord` and call `append_task_log()` in a `finally`
   block so failures are also recorded. No change to the public
   `SandboxResult`.

5. **CLI flag** `--log-file PATH` on `code-exec run` for explicit
   override, and `--no-log` to disable for a single invocation. Both
   map into an optional `log_path: str | None` on `SandboxPolicy` plus
   a `log_enabled: bool` field (default `True`).

6. **Tests**:
   - `test_task_log.py` — unit tests for `TaskLogRecord` serialization,
     `resolve_log_path()` precedence, and `append_task_log()` writing
     valid JSONL (including a concurrency smoke test that writes N
     records from threads and asserts N parseable lines).
   - `test_service.py` — a new case asserts `execute_sandboxed()`
     appends exactly one record with the expected shape when given a
     temp log path.
   - `test_cli.py` — asserts `--log-file` and `--no-log` flags map to
     the policy.
   - `test_e2e.py` — runs `code-exec run --log-file <tmp>` as a real
     subprocess, then parses the jsonl file and asserts its contents
     match the observed envelope.

## Constraints

- **Do not** introduce a third-party logging framework
  (structlog/loguru). Use stdlib + Pydantic only.
- **Do not** change the JSON envelope emitted on stdout. Logging is a
  side file, not a stdout change.
- **Do not** log stdout/stderr *content* — only byte counts. Content
  may contain secrets (CLAUDE.md §5.3).
- **Do not** swallow logging errors silently; write one warning line
  to stderr on failure, prefixed `warning: task-log:`.
- **No changes** to tier backends (`tier1_process.py`, `tier2_*`,
  `tier3_docker.py`). All logging lives in `service.py` +
  `task_log.py`.
- Keep `plan.md`-level scope: no log rotation, no retention, no
  remote sinks. Those can be follow-ups.

## Dependencies

- US-001 (model + writer) must land before US-002 (service
  integration).
- US-002 must land before US-003 (CLI flags), since the flags need a
  working logging path to be observable.
- US-004 (E2E test) is last — it depends on everything else.

## Risks

- **Concurrency**: two `code-exec` processes writing the same file
  could interleave lines. Mitigation: `fcntl.flock(LOCK_EX)` around
  the append; on Windows fall back to best-effort append (document
  this — the package is posix-first).
- **Disk full / permission denied** when writing the log: must not
  crash execution. Mitigation: catch `OSError` specifically inside
  `append_task_log`, log warning, continue.
- **Test flakiness from real clocks**: tests must compare timestamps
  as parseable ISO-8601, not to an expected exact value.
- **Secret leakage**: do not log env vars or command stdout/stderr.
  Only the argv `command` list (already user-provided) and byte
  counts.
- **Spec drift**: `specs/` currently says nothing about task logs.
  Note in the commit message that this is a new capability not yet in
  a spec, and suggest the user update `specs/sandbox_env_parity.md`
  after landing.
