# Test Verification Guide

## Setup

```bash
cd packages/code_execution_tool

# Install dependencies (using uv, which is the expected package manager for hatchling + workspace projects)
uv pip install -e ".[dev]" 2>/dev/null || pip install -e ".[dev]" 2>/dev/null || pip install -e .

# Also install cli-common workspace dependency
cd ../cli_common && pip install -e . && cd ../code_execution_tool
```

If `uv` is available (preferred):
```bash
cd packages/code_execution_tool
uv sync
```

## Test Command

```bash
cd packages/code_execution_tool
python -m pytest tests/ -v
```

Exit code 0 = all tests pass. Non-zero = failure.

## Per-Story Test Commands

| Story  | Command |
|--------|---------|
| US-001 | `python -m pytest tests/test_models.py -v` |
| US-002 | `python -m pytest tests/test_path_security.py -v` |
| US-003 | `python -m pytest tests/test_command_classify.py -v` |
| US-004 | `python -m pytest tests/test_tier1.py -v` |
| US-005 | `python -m pytest tests/test_tier2_seatbelt.py -v` |
| US-006 | `python -m pytest tests/test_tier2_bwrap.py -v` |
| US-007 | `python -m pytest tests/test_tier3_docker.py -v` |
| US-008 | `python -m pytest tests/test_service.py -v` |
| US-009 | `python -m pytest tests/test_cli.py tests/test_e2e.py -v` |

All commands run from `packages/code_execution_tool/`.

## How to Interpret Results

- **PASSED**: criterion met
- **SKIPPED**: platform/dependency not available (e.g., seatbelt tests on Linux, Docker tests without Docker). Skips are expected and OK.
- **FAILED**: criterion not met — read the assertion message for details
- **ERROR**: test itself crashed — likely import error or missing dependency

## Platform-Specific Expectations

- **macOS**: `test_tier2_seatbelt.py` execution tests run; `test_tier2_bwrap.py` execution tests skip
- **Linux**: `test_tier2_bwrap.py` execution tests run (if bwrap installed); `test_tier2_seatbelt.py` execution tests skip
- **Both**: `test_tier1.py`, `test_models.py`, `test_path_security.py`, `test_command_classify.py`, `test_service.py`, `test_cli.py` should all pass
- **Docker tests**: skip unless Docker daemon is running

## Lint / Type Check

Not specified in the project yet. If added later:
```bash
ruff check src/ tests/
mypy src/
```

These are not currently required for acceptance.
