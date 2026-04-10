# Plan: sandbox-env Claude-Code parity upgrades

## Summary

Bring `code-exec` up to parity with Claude Code's native sandbox: profile/config
merging, domain-allow-list network filtering via a stdlib proxy, user-extensible
deny/allow read rules, content scanning, a streaming `wrap` subcommand for
long-lived processes, per-execution log redirection, hard-fail on missing
sandbox, and permission-denial telemetry. Target package is
`packages/code_execution_tool`; no changes to other workspace members.

## Approach

Layer the work foundation-first so each story is independently testable and
leaves the tree green:

1. **Model + profile loader first.** Every later story depends on the new
   `SandboxPolicy` fields and the merge precedence (CLI > project > user >
   bundled default). Land the Pydantic additions, the `profile.py` loader,
   and the bundled `resources/default_profile.json` before any runtime
   behavior changes. Keep backwards compatibility: absent fields default to
   today's behavior.
2. **Path security rework next.** Promote `DEFAULT_DENIED_PATHS` to a
   module-level tuple, add substring matching + glob expansion, wire
   `deny_read_paths` / `allow_read_paths` / `extra_denied_paths` through each
   tier module. No network changes yet.
3. **Execution log redirection + execution_id.** Change the result envelope
   shape once, before the harder features pile on top.
4. **`fail_if_unavailable` + `excluded_commands`.** Small, orthogonal policy
   knobs. Land them together; they only touch `service.py` and `cli.py`.
5. **Network allow-list + filtering proxy.** The biggest story. Build
   `network_policy.py`, the stdlib CONNECT proxy, then wire it into all three
   tier modules. Keep the per-tier diffs minimal by factoring
   `_build_sandboxed_command` out of `execute_sandboxed`.
6. **Content scanner.** Vendored + pruned hermes-agent pattern set. Integrates
   at the proxy boundary and at `service`/`wrap` entry.
7. **`code-exec wrap` subcommand.** Reuses `_build_sandboxed_command`. Adds
   streaming passthrough, tee-to-log, signal forwarding.
8. **Denial parser + telemetry.** Per-tier regex parsers; augments failure
   envelopes with `denials` + `suggested_profile_patch`; appends to
   `~/.local/state/code-exec/denials.jsonl`.
9. **QoL commands.** `print-policy`, `init`, `gc-logs`; final polish + doc.

Each story ends with `uv run pytest packages/code_execution_tool/tests/`
green and at least one manual smoke of the new surface per CLAUDE.md §6.

## Constraints

- **Stdlib only for the proxy.** No aiohttp/httpx/mitmproxy. ~150 lines of
  `http.server` + raw sockets.
- **No behavior change for unset fields.** A pre-parity profile / CLI call must
  still produce today's envelope shape for the story where the envelope
  changes; after that story, all stories use the new shape.
- **Seatbelt is deprecated but stays.** Accept the warning; do not try to
  replace it.
- **Managed scope is out of scope.** Three precedence layers, not four.
- **No new runtime deps.** Pydantic v2 and Typer are already present; nothing
  else.
- **Do not touch `packages/cli_common`** except to add error codes if strictly
  needed.
- **Do not modify `ralph-harness`.** This spec lands standalone; harness
  integration is a separate spec.
- **`DEFAULT_DENIED_PATHS` is additive only** — profiles can widen the
  blocklist, never shrink it.
- **Content scanner is warn-by-default**, not block. False positives must not
  break existing workflows.

## Dependencies

- **US-001 (models + profile loader + bundled default)** blocks every later
  story — they all read new `SandboxPolicy` fields.
- **US-002 (path_security rework)** blocks US-005 (proxy) only loosely (they
  touch different tier-module sections) but should land first to keep tier
  diffs small.
- **US-003 (execution_id + log redirection)** blocks US-007 (`wrap` tees to
  the same log path) and US-008 (denial parser reads log tail).
- **US-005 (proxy)** blocks US-006 (content scanner integrates at the proxy
  boundary). The scanner's command-string path can land without the proxy, but
  testing is cleaner once the proxy exists.
- **US-007 (`wrap`)** depends on US-003 and the `_build_sandboxed_command`
  factor-out that US-005 performs.
- **US-008 (denial parser)** depends on US-002 (to have something to deny)
  and US-003 (log path).
- **US-009 (QoL CLI)** depends on everything else — `print-policy` must show
  all new fields, `init` uses the bundled default from US-001.

## Risks

- **Proxy CONNECT tunnelling is fiddly.** Raw-socket half-duplex forwarding
  is where stdlib proxies usually break. Mitigation: copy the idiomatic
  `selectors`-based loop; write a test that actually runs `curl` through the
  proxy against a loopback HTTPS server; ship a documented v1 fallback
  (policy field exists, proxy disabled) if the proxy blows the story budget.
- **Seatbelt substring `deny_read_paths`.** Seatbelt has no "contains" primitive.
  Glob-expand at policy compile time (`/Users/*/.ssh`, `/home/*/.ssh`, etc.)
  and emit a belt-and-suspenders regex `deny`. Test on a fixture filesystem,
  not the dev box `$HOME`.
- **bwrap + loopback proxy.** `--unshare-net` is all-or-nothing. When
  `allowed_domains` is non-empty we must drop `--unshare-net` and rely on the
  proxy for containment. Document this trade-off in the story; make sure the
  test explicitly covers both modes.
- **Log redirection breaking existing tests.** `test_e2e.py` parses `stdout`
  from the envelope today. US-003 must update those assertions in lockstep
  with the envelope change. Do not leave the suite red for more than one
  story.
- **Content scanner false positives.** Vendored patterns will fire on
  legitimate test fixtures (the repo itself contains strings like "ignore
  previous instructions" in specs). Scanner defaults to `warn`, not `block`;
  tests must exercise both modes and the `content_scan_allowlist` escape
  hatch.
- **Pydantic v2 forward-ref / default-factory traps.** New list fields need
  `Field(default_factory=list)`, not `= []`. Obvious once you trip it but easy
  to miss on review.
- **Global state around the proxy subprocess.** Start/stop must be
  exception-safe (contextmanager) or a failed exec leaks a listening socket
  on 127.0.0.1. Use `try/finally` in `execute_sandboxed` and `wrap`.
- **Tests that require actual Seatbelt/bwrap/Docker.** `pytest.mark.skipif`
  on `sys.platform` and on backend availability; never assume CI has any
  particular backend.

## Out of scope

- Managed (company-policy) scope profiles.
- HTTPS MITM (we scan CONNECT targets + SNI only).
- `ralph-harness` integration.
- Any changes to `packages/cli_common` beyond optional new error codes.
- Replacing Seatbelt with a non-deprecated macOS mechanism.
