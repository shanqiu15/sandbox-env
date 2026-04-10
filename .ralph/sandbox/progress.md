# Progress

## Implementer — US-001 (attempt 1)
- Created: `packages/cli_common/` — minimal package with `ToolException`, `format_result`, `format_error`
- Created: `packages/code_execution_tool/` — full src layout with `pyproject.toml`, `__init__.py`, `models.py`, `errors.py`
- Created: `packages/code_execution_tool/tests/test_models.py` — 18 tests covering all models, defaults, constraints
- Created: `pyproject.toml` (workspace root) with uv workspace config
- Updated: `.gitignore` to exclude `__pycache__/`, `.venv/`, etc.
- Criteria believed met: all 8 (directory structure, pyproject.toml fields, cli_common package, all models defined, SandboxPolicy defaults match spec, SandboxError extends ToolException, test validations, pytest exits 0)
- Blockers: none
- Note: Some `__pycache__` files were accidentally committed due to sandbox permission restrictions on `git restore --staged` and `rm`

## Evaluator — US-001 (attempt 1)
- Verdict: PASS
- Tests: `python -m pytest tests/test_models.py -v` exited 0, 18/18 passing
- Criterion 1: PASS — directory and __init__.py exist
- Criterion 2: PASS — pyproject.toml has correct name, requires-python, dependencies
- Criterion 3: PASS — cli_common has ToolException, format_result, format_error
- Criterion 4: PASS — all 7 model/enum types defined in models.py
- Criterion 5: PASS — SandboxPolicy defaults match spec (tier=os, timeout=30, max_output_bytes=50000, allow_network=False, docker_image=python:3.12-slim)
- Criterion 6: PASS — SandboxError(ToolException) with code, message, details
- Criterion 7: PASS — tests validate timeout constraints (>0, <=600), enum values, defaults
- Criterion 8: PASS — pytest exits 0
- Note: __pycache__ files were committed (minor hygiene issue, not blocking)

## Implementer — US-002 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/path_security.py` — WRITE_DENIED_PATHS, WRITE_DENIED_PREFIXES, validate_write_path(), resolve_policy_paths()
- Created: `packages/code_execution_tool/tests/test_path_security.py` — 28 tests covering denied paths, denied prefixes, validate_write_path (denied + allowed + symlink), resolve_policy_paths (tilde, relative, absolute, dedup, symlinks, field preservation)
- Key decision: stored resolved (os.path.realpath) paths in WRITE_DENIED_PATHS/PREFIXES to handle platform symlinks (macOS /etc → /private/etc)
- Criteria believed met: all 7 (file exists, denied paths, denied prefixes, validate_write_path returns error/None correctly, resolve_policy_paths expands/resolves/absolutifies, symlink caught, tests pass exit 0)
- Blockers: none

## Evaluator — US-002 (attempt 1)
- Verdict: PASS
- Tests: `python -m pytest tests/test_path_security.py -v` exited 0, 28/28 passing
- Criterion 1: PASS — path_security.py exists at correct path
- Criterion 2: PASS — WRITE_DENIED_PATHS includes all 8 required files
- Criterion 3: PASS — WRITE_DENIED_PREFIXES includes all 6 required directories
- Criterion 4: PASS — validate_write_path('~/.ssh/id_rsa') returns error, validate_write_path('/tmp/safe') returns None
- Criterion 5: PASS — resolve_policy_paths() expands ~, resolves symlinks, converts relative to absolute
- Criterion 6: PASS — symlink to ~/.ssh/config caught after resolution
- Criterion 7: PASS — pytest exits 0
- Note: pytest not in pyproject.toml dev deps; had to `uv add --dev pytest` at workspace root to run tests. Minor setup issue, not blocking.

## Implementer — US-003 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/command_classify.py` — CommandRisk enum, SAFE_EXECUTABLES, SANDBOXED_EXECUTABLES, BLOCKED_PATTERNS, _extract_executable(), classify_command()
- Created: `packages/code_execution_tool/tests/test_command_classify.py` — 65 tests covering enum values, frozenset contents, executable extraction (env vars, paths, pipes, empty), classification (safe, sandboxed, blocked, dangerous)
- Criteria believed met: all 10 (command_classify.py exists with CommandRisk, SAFE_EXECUTABLES frozenset, SANDBOXED_EXECUTABLES frozenset, BLOCKED_PATTERNS list, classify safe/sandboxed/blocked, _extract_executable with env/path handling, tests pass exit 0)
- Blockers: none

## Evaluator — US-003 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_command_classify.py -v` exited 0, 65/65 passing
- Criterion 1: PASS — command_classify.py exists with CommandRisk enum (SAFE, SANDBOXED, DANGEROUS, BLOCKED)
- Criterion 2: PASS — SAFE_EXECUTABLES is frozenset with ls, cat, head, tail, grep, echo, date, pwd, etc.
- Criterion 3: PASS — SANDBOXED_EXECUTABLES is frozenset with python, python3, node, pip, npm, git, make, gcc, pytest, etc.
- Criterion 4: PASS — BLOCKED_PATTERNS contains sudo, rm -rf /, mkfs, fork bomb pattern
- Criterion 5: PASS — classify_command('ls -la') returns CommandRisk.SAFE
- Criterion 6: PASS — classify_command('python3 script.py') returns CommandRisk.SANDBOXED
- Criterion 7: PASS — classify_command('sudo rm -rf /') returns CommandRisk.BLOCKED
- Criterion 8: PASS — _extract_executable('ENV=val python3 foo.py') returns 'python3'
- Criterion 9: PASS — _extract_executable('/usr/bin/python3 foo.py') returns 'python3'
- Criterion 10: PASS — pytest exits 0 with 65/65 passing

## Implementer — US-004 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/tier1_process.py` — run_process() with subprocess.run(), timeout (SIGKILL), output truncation, no shell=True
- Created: `packages/code_execution_tool/src/code_execution_tool/service.py` — _truncate() helper preserving first 80% and last 15% with marker
- Created: `packages/code_execution_tool/tests/test_tier1.py` — 16 tests covering basic execution, no-shell verification, timeout/kill, truncation, _truncate helper
- Fixed: TimeoutExpired returns bytes not str; added decode handling
- Criteria believed met: all 8 (tier1_process.py exists, no shell=True, timeout→SIGKILL with partial capture, 80%/15% truncation, hello world test, infinite loop test, 100KB truncation test, pytest exits 0)
- Blockers: none

## Evaluator — US-004 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_tier1.py -v` exited 0, 16/16 passing
- Criterion 1: PASS — tier1_process.py exists with run_process(command, workspace, timeout, max_output_bytes) -> SandboxResult
- Criterion 2: PASS — no shell=True; command passed as list, confirmed by test_no_shell_expansion
- Criterion 3: PASS — timeout raises TimeoutExpired, partial output captured, timed_out=True, exit_code=-1
- Criterion 4: PASS — _truncate in service.py preserves first 80% and last 15% with marker
- Criterion 5: PASS — hello world returns success=True, stdout='hello\n', exit_code=0
- Criterion 6: PASS — infinite loop with 1s timeout returns timed_out=True, exit_code=-1
- Criterion 7: PASS — 100KB output with max_output_bytes=1000 returns truncated=True
- Criterion 8: PASS — pytest exits 0 with 16/16 passing

## Implementer — US-005 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/tier2_seatbelt.py` — SEATBELT_EXECUTABLE, SEATBELT_BASE_POLICY, build_seatbelt_policy(), build_seatbelt_command()
- Created: `packages/code_execution_tool/tests/test_tier2_seatbelt.py` — 27 tests: constants (6), policy generation (10), command assembly (6), macOS execution (5 with skipif)
- Key fix: Added root-level symlink reads `(literal "/")`, `(literal "/etc")`, `(literal "/var")`, `(literal "/tmp")` to base policy — macOS needs these to resolve /etc→/private/etc etc. symlinks, without them sandbox-exec SIGABRTs
- Criteria believed met: all 8 (tier2_seatbelt.py with SEATBELT_EXECUTABLE, SEATBELT_BASE_POLICY starts with (version 1) and has (deny default), build_seatbelt_policy returns policy+params with -D WORKSPACE/TMPDIR/HOME, extra write_paths add WRITABLE_ROOT_N rules, allow_network appends network-outbound, build_seatbelt_command returns correct list, tests use skipif for execution, pytest exits 0)
- Blockers: none

## Evaluator — US-005 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_tier2_seatbelt.py -v` exited 0, 27/27 passing
- Criterion 1: PASS — tier2_seatbelt.py exists with SEATBELT_EXECUTABLE='/usr/bin/sandbox-exec'
- Criterion 2: PASS — SEATBELT_BASE_POLICY starts with '(version 1)' and contains '(deny default)'
- Criterion 3: PASS — build_seatbelt_policy() returns (policy_str, param_list) with -D WORKSPACE=, -D TMPDIR=, -D HOME= parameters
- Criterion 4: PASS — extra write_paths appends WRITABLE_ROOT_N rules and -D params (tested with 2 paths)
- Criterion 5: PASS — allow_network=True appends '(allow network-outbound)' to policy
- Criterion 6: PASS — build_seatbelt_command() returns ['/usr/bin/sandbox-exec', '-p', policy, *params, '--', *command]
- Criterion 7: PASS — execution tests use @pytest.mark.skipif(not sys.platform=='darwin')
- Criterion 8: PASS — pytest exits 0 with 27/27 passing
- Note: Implementation includes extra macOS symlink resolution rules for /etc, /var, /tmp — good practical addition

## Implementer — US-006 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/tier2_bwrap.py` — check_bwrap() -> BwrapStatus, build_bwrap_command() with --ro-bind / /, --bind workspace, --unshare-net, --die-with-parent, --new-session
- Created: `packages/code_execution_tool/tests/test_tier2_bwrap.py` — 23 tests: check_bwrap mocked (6), build_bwrap_command pure logic (13), Linux execution (4 with skip_not_linux/skip_no_bwrap markers)
- Criteria believed met: all 9 (tier2_bwrap.py exists, check_bwrap returns unavailable when not found, tests --unshare-user --unshare-net, --ro-bind / /, --bind workspace workspace, --unshare-net conditional, --die-with-parent + --new-session, skip markers, pytest exits 0)
- Blockers: none

## Evaluator — US-006 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_tier2_bwrap.py -v` exited 0, 19 passed, 4 skipped
- Criterion 1: PASS — tier2_bwrap.py exists with check_bwrap() -> BwrapStatus and build_bwrap_command()
- Criterion 2: PASS — check_bwrap() returns BwrapStatus(available=False) when bwrap not found
- Criterion 3: PASS — check_bwrap() tests namespace support with --unshare-user --unshare-net (verified via mock assertion)
- Criterion 4: PASS — build_bwrap_command() includes '--ro-bind', '/', '/'
- Criterion 5: PASS — build_bwrap_command() includes '--bind', workspace, workspace
- Criterion 6: PASS — '--unshare-net' conditional on allow_network=False and supports_unshare_net=True
- Criterion 7: PASS — '--die-with-parent' and '--new-session' present
- Criterion 8: PASS — skip_not_linux/skip_no_bwrap markers used; command tests pass on all platforms
- Criterion 9: PASS — pytest exits 0

## Implementer — US-007 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/tier3_docker.py` — DOCKER_SEARCH_PATHS, check_docker() -> DockerStatus (shutil.which + fallback + daemon version check), build_docker_command() with full security hardening
- Created: `packages/code_execution_tool/tests/test_tier3_docker.py` — 32 tests: search paths (3), check_docker mocked (6), build_docker_command pure logic (19), Docker execution (4 with skip_no_docker marker)
- Criteria believed met: all 9 (tier3_docker.py exists with DOCKER_SEARCH_PATHS/check_docker/build_docker_command, shutil.which + fallback, daemon verified via version --format, --cap-drop ALL + --cap-add DAC_OVERRIDE/CHOWN/FOWNER, --security-opt no-new-privileges + --pids-limit 256, --network=none conditional, workspace mount + -w /workspace, skip_no_docker marker, pytest exits 0 with 32/32 passing)
- Blockers: none

## Evaluator — US-007 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_tier3_docker.py -v` exited 0, 32/32 passing
- Criterion 1: PASS — tier3_docker.py exists with DOCKER_SEARCH_PATHS, check_docker() -> DockerStatus, build_docker_command()
- Criterion 2: PASS — check_docker() uses shutil.which() then falls back to DOCKER_SEARCH_PATHS
- Criterion 3: PASS — check_docker() verifies daemon via 'docker version --format {{.Server.Version}}'
- Criterion 4: PASS — --cap-drop ALL, --cap-add DAC_OVERRIDE/CHOWN/FOWNER present
- Criterion 5: PASS — --security-opt no-new-privileges, --pids-limit 256 present
- Criterion 6: PASS — --network=none when allow_network=False
- Criterion 7: PASS — workspace mounted to /workspace:rw, -w /workspace set
- Criterion 8: PASS — command tests are pure logic (all platforms), execution tests use skip_no_docker marker
- Criterion 9: PASS — pytest exits 0 with 32/32 passing

## Implementer — US-008 (attempt 1)
- Changed: `packages/code_execution_tool/src/code_execution_tool/service.py` — rewrote with select_sandbox(), execute_sandboxed(), check_availability(), _truncate()
- Created: `packages/code_execution_tool/tests/test_service.py` — 29 tests covering _truncate (7), select_sandbox fallback logic (10), execute_sandboxed orchestration (8), check_availability (4)
- select_sandbox falls back docker→os→process with stderr warnings on each downgrade
- execute_sandboxed validates workspace, canonicalizes paths, creates temp dir, delegates to correct backend, applies Tier 1 limits
- check_availability probes seatbelt (macOS), bwrap (Linux), docker and returns SandboxAvailability
- All 29 new tests pass; all 234 existing tests still pass (4 skipped for bwrap on macOS)
- Criteria believed met: all 8
- Blockers: none

## Evaluator — US-008 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_service.py -v` exited 0, 29/29 passing
- Criterion 1: PASS — service.py exists with select_sandbox(), execute_sandboxed(), check_availability(), _truncate()
- Criterion 2: PASS — select_sandbox() falls back docker→os→process with stderr warnings on downgrade
- Criterion 3: PASS — execute_sandboxed() validates workspace, canonicalizes paths, creates temp dir, delegates to backend
- Criterion 4: PASS — Tier 1 limits (timeout, output cap via _truncate) applied regardless of tier
- Criterion 5: PASS — check_availability() probes seatbelt (macOS), bwrap (Linux), docker; returns SandboxAvailability
- Criterion 6: PASS — _truncate() keeps first 80% and last 15% with '[...truncated N chars...]' marker
- Criterion 7: PASS — 29 tests cover _truncate (7), select_sandbox fallback (9), execute_sandboxed orchestration (8), check_availability (5)
- Criterion 8: PASS — pytest exits 0

## Implementer — US-009 (attempt 1)
- Created: `packages/code_execution_tool/src/code_execution_tool/cli.py` — typer app with `run` and `check` commands, `_resolve_defaults()` for env vars, `_resolve_command()` for input mode resolution, JSON output via cli_common
- Created: `packages/code_execution_tool/tests/test_cli.py` — 18 tests: _resolve_defaults (4), _resolve_command (6), run command (7), check command (1)
- Created: `packages/code_execution_tool/tests/test_e2e.py` — 12 tests: check E2E (3), run E2E (9) covering --command, --file, stdin, --timeout, invalid tier, JSON format
- pyproject.toml already had `[project.scripts] code-exec = "code_execution_tool.cli:app"`
- All 264 tests pass (4 skipped for bwrap on macOS), `python -m pytest tests/ -v` exits 0
- Criteria believed met: all 9
- Blockers: none

## Evaluator — US-009 (attempt 1)
- Verdict: PASS
- Tests: `uv run python -m pytest tests/test_cli.py tests/test_e2e.py -v` exited 0, 30/30 passing; full suite 264 passed, 4 skipped
- Criterion 1: PASS — cli.py exists with typer app, 'run' and 'check' commands
- Criterion 2: PASS — pyproject.toml [project.scripts] maps 'code-exec' to 'code_execution_tool.cli:app'
- Criterion 3: PASS — --file, --command, and stdin input modes all work (unit + E2E)
- Criterion 4: PASS — all flags present: --tier, --timeout, --allow-network, --writable-path, --readable-path, --workspace, --image, --memory, --cpus, --max-output
- Criterion 5: PASS — JSON output {"ok": true, "result": {...}} and {"ok": false, "error": {...}} verified
- Criterion 6: PASS — _resolve_defaults() reads all spec env vars (SANDBOX_DEFAULT_TIER, SANDBOX_TIMEOUT, etc.)
- Criterion 7: PASS — test_cli.py 18/18 passing
- Criterion 8: PASS — test_e2e.py 12/12 passing; check returns platform field, run --command "echo hi" returns stdout='hi\n'
- Criterion 9: PASS — `python -m pytest tests/ -v` exits 0 with 264 passed, 4 skipped
