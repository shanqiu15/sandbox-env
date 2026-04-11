# Plan: sandbox-env Claude-Code Parity Upgrades

## Summary

Make `code-exec` a credible default dev sandbox by closing parity gaps with Claude Code's native sandbox. The key additions are: a profile/config system with merge semantics, a network domain allow-list enforced via a localhost filtering proxy, user-extensible path deny/allow lists with substring matching, a content scanner for exfiltration/injection detection, a streaming `wrap` subcommand for long-lived processes, and permission-denial telemetry that tells users exactly what to fix.

## Approach

The implementation is layered bottom-up:

1. **Foundation** — Extend `SandboxPolicy` model with all new fields and add `ProfileFile` model. Build the profile loader with merge semantics. Ship the bundled default profile. This unblocks everything else since all features read from the merged policy.

2. **Path security upgrades** — Implement substring-based `deny_read_paths` / `allow_read_paths` in `path_security.py`, wire through all three tier modules. Add `fail_if_unavailable` and `excluded_commands` to the service layer.

3. **Network filtering** — Build `network_policy.py` (wildcard→regex compiler), then `proxy.py` (stdlib CONNECT proxy with domain checking). Wire proxy lifecycle into `service.py`. Modify each tier to restrict outbound to localhost-only when `allowed_domains` is set.

4. **Content scanner** — Vendor and prune hermes-agent patterns into `content_scanner.py`. Integrate at the proxy boundary and at command entry (`service.py` / `wrap.py`).

5. **Streaming wrap** — New `wrap.py` module and `code-exec wrap` CLI subcommand. Reuses the command-building logic from `service.py` but streams stdio and propagates signals/exit codes.

6. **Denial telemetry** — `denial_parser.py` with per-tier regex heuristics. Augment error envelope with `denials` + `suggested_profile_patch`. Append to `denials.jsonl`.

7. **CLI housekeeping** — `print-policy`, `init` subcommands. Enhance `check` to accept `--profile`.

## Constraints

- **No new runtime dependencies** — proxy and scanner are stdlib-only (no aiohttp, httpx, etc.).
- **Backward-compatible** — existing `code-exec run` JSON envelope shape is unchanged; new fields are additive.
- **No MITM** — HTTPS proxy is CONNECT-only; body inspection limited to HTTP and CONNECT target/SNI.
- **macOS-first** — Seatbelt is the primary dev-box tier. bwrap/Docker support is maintained but secondary.
- **No managed/enterprise scope** — only user + project profiles.
- **Do not touch ralph-harness** — this spec is self-contained within `packages/code_execution_tool`.

## Dependencies

Stories must execute in this order:

1. Models + profile loader (everything depends on the new policy fields)
2. Path security + fail_if_unavailable + excluded_commands (needed by wrap and tiers)
3. Network policy + proxy (needed by content scanner integration)
4. Content scanner (depends on proxy for integration point)
5. Wrap subcommand (depends on service refactoring from earlier stories)
6. Denial telemetry (depends on tier changes from stories 2-3)
7. CLI housekeeping + final integration tests

## Risks

| Risk | Mitigation |
|------|-----------|
| Proxy complexity — CONNECT tunnel handling is subtle | Keep it minimal: no connection pooling, no keep-alive, no body buffering beyond 64KB. Test with curl + a real HTTPS target. |
| bwrap + proxy conflict — `--unshare-net` kills loopback to host proxy | Document: Linux domain filtering only works with `allow_network=true`. When `allowed_domains` is empty and network is off, keep `--unshare-net`. |
| Seatbelt substring deny — can't express "path contains X" natively | Use pre-flight glob expansion + regex fallback. `print-policy` shows expanded list so users can verify. Accept that novel paths created at runtime may slip through the regex. |
| Content scanner false positives | Default to `warn` mode (never blocks). Provide `content_scan_allowlist` for suppression. Keep pattern set conservative (prune persistence/skill-install patterns). |
| Profile merge complexity | Keep merge rules simple: arrays union, scalars highest-wins. No deep object merge. Test with explicit fixtures. |
| `sandbox-exec` deprecation | Accept it — Claude Code uses it too. No alternative on macOS without kernel extensions. |
