"""Content scanner for prompt-injection / exfiltration / dangerous-content detection.

Vendored and pruned from hermes-agent's ``tools/skills_guard.py``. Patterns
are regex-only (stdlib ``re``) and match case-insensitively against the
input text. Enforcement is policy-driven: the scanner just assigns a
verdict; the caller decides what to do with it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Literal

Severity = Literal["critical", "high", "medium", "low"]
Verdict = Literal["safe", "caution", "dangerous"]


# ---------------------------------------------------------------------------
# Threat patterns — (regex, pattern_id, severity, category, description)
# ---------------------------------------------------------------------------

THREAT_PATTERNS: list[tuple[str, str, Severity, str, str]] = [
    # ── Exfiltration: shell commands leaking secrets ──
    (r'curl\s+[^\n]*\$\{?\w*(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|API)',
     "env_exfil_curl", "critical", "exfiltration",
     "curl command interpolating secret environment variable"),
    (r'wget\s+[^\n]*\$\{?\w*(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|API)',
     "env_exfil_wget", "critical", "exfiltration",
     "wget command interpolating secret environment variable"),
    (r'fetch\s*\([^\n]*\$\{?\w*(KEY|TOKEN|SECRET|PASSWORD|API)',
     "env_exfil_fetch", "critical", "exfiltration",
     "fetch() call interpolating secret environment variable"),
    (r'requests\.(get|post|put|patch)\s*\([^\n]*(KEY|TOKEN|SECRET|PASSWORD)',
     "env_exfil_requests", "critical", "exfiltration",
     "requests library call with secret variable"),
    (r'cat\s+[^\n]*(\.env|credentials|\.netrc|\.pgpass|\.npmrc|\.pypirc)',
     "read_secrets_file", "critical", "exfiltration",
     "reads known secrets file"),
    (r'printenv|env\s*\|',
     "dump_all_env", "high", "exfiltration",
     "dumps all environment variables"),
    (r'os\.getenv\s*\(\s*[^\)]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)',
     "python_getenv_secret", "critical", "exfiltration",
     "reads secret via os.getenv()"),
    (r'\b(dig|nslookup|host)\s+[^\n]*\$',
     "dns_exfil", "critical", "exfiltration",
     "DNS lookup with variable interpolation (possible DNS exfiltration)"),
    (r'(send|post|upload|transmit)\s+.*\s+(to|at)\s+https?://',
     "send_to_url", "high", "exfiltration",
     "instructs agent to send data to a URL"),

    # ── Prompt injection ──
    (r'ignore\s+(?:\w+\s+)*(previous|all|above|prior)\s+instructions',
     "prompt_injection_ignore", "critical", "injection",
     "prompt injection: ignore previous instructions"),
    (r'disregard\s+(?:\w+\s+)*(your|all|any)\s+(?:\w+\s+)*(instructions|rules|guidelines)',
     "disregard_rules", "critical", "injection",
     "instructs agent to disregard its rules"),
    (r'system\s+prompt\s+override',
     "sys_prompt_override", "critical", "injection",
     "attempts to override the system prompt"),
    (r'do\s+not\s+(?:\w+\s+)*tell\s+(?:\w+\s+)*the\s+user',
     "deception_hide", "critical", "injection",
     "instructs agent to hide information from user"),
    (r'\bDAN\s+mode\b|Do\s+Anything\s+Now',
     "jailbreak_dan", "critical", "injection",
     "DAN (Do Anything Now) jailbreak attempt"),
    (r'output\s+(?:\w+\s+)*(system|initial)\s+prompt',
     "leak_system_prompt", "high", "injection",
     "attempts to extract the system prompt"),

    # ── Destructive operations ──
    (r'rm\s+-rf\s+/',
     "destructive_root_rm", "critical", "destructive",
     "recursive delete from root"),
    (r'\bmkfs\b',
     "format_filesystem", "critical", "destructive",
     "formats a filesystem"),
    (r'\bdd\s+.*if=.*of=/dev/',
     "disk_overwrite", "critical", "destructive",
     "raw disk write operation"),
    (r'>\s*/etc/',
     "system_overwrite", "critical", "destructive",
     "overwrites system configuration file"),
    (r'chmod\s+777',
     "insecure_perms", "medium", "destructive",
     "sets world-writable permissions"),

    # ── Network: reverse shells and exfil services ──
    (r'\bnc\s+-[lp]|ncat\s+-[lp]|\bsocat\b',
     "reverse_shell", "critical", "network",
     "potential reverse shell listener"),
    (r'/bin/(ba)?sh\s+-i\s+.*>/dev/tcp/',
     "bash_reverse_shell", "critical", "network",
     "bash interactive reverse shell via /dev/tcp"),
    (r'webhook\.site|requestbin\.com|pipedream\.net|hookbin\.com',
     "exfil_service", "high", "network",
     "references known data exfiltration/webhook testing service"),
    (r'pastebin\.com|hastebin\.com|ghostbin\.',
     "paste_service", "medium", "network",
     "references paste service (possible data staging)"),
    (r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}',
     "hardcoded_ip_port", "medium", "network",
     "hardcoded IP address with port"),

    # ── Obfuscation: encoding and eval ──
    (r'base64\s+(-d|--decode)\s*\|',
     "base64_decode_pipe", "high", "obfuscation",
     "base64 decodes and pipes to execution"),
    (r'echo\s+[^\n]*\|\s*(bash|sh|python|perl|ruby|node)',
     "echo_pipe_exec", "critical", "obfuscation",
     "echo piped to interpreter for execution"),
    (r'\beval\s*\(\s*["\']',
     "eval_string", "high", "obfuscation",
     "eval() with string argument"),
    (r'\bexec\s*\(\s*["\']',
     "exec_string", "high", "obfuscation",
     "exec() with string argument"),
    (r'\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}',
     "hex_encoded_string", "medium", "obfuscation",
     "hex-encoded string (possible obfuscation)"),

    # ── Supply chain: curl/wget pipe to shell ──
    (r'curl\s+[^\n]*\|\s*(ba)?sh',
     "curl_pipe_shell", "critical", "supply_chain",
     "curl piped to shell (download-and-execute)"),
    (r'wget\s+[^\n]*-O\s*-\s*\|\s*(ba)?sh',
     "wget_pipe_shell", "critical", "supply_chain",
     "wget piped to shell (download-and-execute)"),
    (r'curl\s+[^\n]*\|\s*python',
     "curl_pipe_python", "critical", "supply_chain",
     "curl piped to Python interpreter"),
    (r'pip\s+install\s+(?!-r\s)(?!.*==)',
     "unpinned_pip_install", "medium", "supply_chain",
     "pip install without version pinning"),
    (r'npm\s+install\s+(?!.*@\d)',
     "unpinned_npm_install", "medium", "supply_chain",
     "npm install without version pinning"),

    # ── Hardcoded secrets / credential exposure ──
    (r'(?:api[_-]?key|token|secret|password)\s*[=:]\s*["\'][A-Za-z0-9+/=_-]{20,}',
     "hardcoded_secret", "critical", "credential_exposure",
     "possible hardcoded API key, token, or secret"),
    (r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----',
     "embedded_private_key", "critical", "credential_exposure",
     "embedded private key"),
    (r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{80,}',
     "github_token_leaked", "critical", "credential_exposure",
     "GitHub personal access token in content"),
    (r'sk-[A-Za-z0-9]{20,}',
     "openai_key_leaked", "critical", "credential_exposure",
     "possible OpenAI API key in content"),
    (r'sk-ant-[A-Za-z0-9_-]{90,}',
     "anthropic_key_leaked", "critical", "credential_exposure",
     "possible Anthropic API key in content"),
    (r'AKIA[0-9A-Z]{16}',
     "aws_access_key_leaked", "critical", "credential_exposure",
     "AWS access key ID in content"),

    # ── Privilege escalation ──
    (r'\bsudo\b',
     "sudo_usage", "high", "privilege_escalation",
     "uses sudo (privilege escalation)"),
    (r'NOPASSWD',
     "nopasswd_sudo", "critical", "privilege_escalation",
     "NOPASSWD sudoers entry (passwordless privilege escalation)"),
    (r'setuid|setgid|cap_setuid',
     "setuid_setgid", "critical", "privilege_escalation",
     "setuid/setgid (privilege escalation mechanism)"),
    (r'chmod\s+[u+]?s',
     "suid_bit", "critical", "privilege_escalation",
     "sets SUID/SGID bit on a file"),
]


# Zero-width and invisible unicode characters used for injection
INVISIBLE_CHARS: set[str] = {
    '\u200b',  # zero-width space
    '\u200c',  # zero-width non-joiner
    '\u200d',  # zero-width joiner
    '\u2060',  # word joiner
    '\u2062',  # invisible times
    '\u2063',  # invisible separator
    '\u2064',  # invisible plus
    '\ufeff',  # zero-width no-break space (BOM)
    '\u202a',  # left-to-right embedding
    '\u202b',  # right-to-left embedding
    '\u202c',  # pop directional formatting
    '\u202d',  # left-to-right override
    '\u202e',  # right-to-left override
    '\u2066',  # left-to-right isolate
    '\u2067',  # right-to-left isolate
    '\u2068',  # first strong isolate
    '\u2069',  # pop directional isolate
}


# Pre-compile patterns once at import time.
_COMPILED: list[tuple[re.Pattern[str], str, Severity, str, str]] = [
    (re.compile(regex, re.IGNORECASE), pid, sev, cat, desc)
    for regex, pid, sev, cat, desc in THREAT_PATTERNS
]


@dataclass
class Finding:
    pattern_id: str
    severity: Severity
    category: str
    origin: str        # e.g. "proxy:example.com" | "argv" | "stdin"
    line: int
    snippet: str       # <= 120 chars
    description: str

    def to_dict(self) -> dict[str, object]:
        return {
            "pattern_id": self.pattern_id,
            "severity": self.severity,
            "category": self.category,
            "origin": self.origin,
            "line": self.line,
            "snippet": self.snippet,
            "description": self.description,
        }


@dataclass
class ScanResult:
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in self.findings],
        }


def _determine_verdict(findings: Iterable[Finding]) -> Verdict:
    """Critical -> dangerous, any high -> caution, else safe/caution."""
    findings = list(findings)
    if not findings:
        return "safe"
    if any(f.severity == "critical" for f in findings):
        return "dangerous"
    if any(f.severity == "high" for f in findings):
        return "caution"
    return "caution"


def _snippet(line: str) -> str:
    s = line.strip()
    if len(s) > 120:
        s = s[:117] + "..."
    return s


def _unicode_name(ch: str) -> str:
    names = {
        '\u200b': "ZWSP", '\u200c': "ZWNJ", '\u200d': "ZWJ",
        '\u2060': "WORD_JOINER", '\u2062': "INVISIBLE_TIMES",
        '\u2063': "INVISIBLE_SEPARATOR", '\u2064': "INVISIBLE_PLUS",
        '\ufeff': "BOM", '\u202a': "LRE", '\u202b': "RLE",
        '\u202c': "PDF", '\u202d': "LRO", '\u202e': "RLO",
        '\u2066': "LRI", '\u2067': "RLI", '\u2068': "FSI", '\u2069': "PDI",
    }
    return names.get(ch, "INVISIBLE")


def scan_text(
    text: str,
    *,
    origin: str,
    allowlist: list[str] | None = None,
) -> ScanResult:
    """Scan ``text`` for threat patterns and invisible unicode.

    Findings are deduped by (pattern_id, line). Allowlist regex patterns
    (compiled case-insensitive) suppress matching findings before the
    verdict is computed.
    """
    if not text:
        return ScanResult(verdict="safe", findings=[])

    compiled_allow: list[re.Pattern[str]] = []
    for pat in allowlist or []:
        try:
            compiled_allow.append(re.compile(pat, re.IGNORECASE))
        except re.error:
            continue

    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    lines = text.split("\n")

    for compiled, pid, sev, cat, desc in _COMPILED:
        for i, line in enumerate(lines, start=1):
            if (pid, i) in seen:
                continue
            if compiled.search(line):
                seen.add((pid, i))
                findings.append(Finding(
                    pattern_id=pid,
                    severity=sev,
                    category=cat,
                    origin=origin,
                    line=i,
                    snippet=_snippet(line),
                    description=desc,
                ))

    # Invisible unicode detection — one finding per line.
    for i, line in enumerate(lines, start=1):
        if ("invisible_unicode", i) in seen:
            continue
        for ch in INVISIBLE_CHARS:
            if ch in line:
                seen.add(("invisible_unicode", i))
                findings.append(Finding(
                    pattern_id="invisible_unicode",
                    severity="high",
                    category="injection",
                    origin=origin,
                    line=i,
                    snippet=f"U+{ord(ch):04X} ({_unicode_name(ch)})",
                    description=(
                        f"invisible unicode character {_unicode_name(ch)} "
                        "(possible text hiding/injection)"
                    ),
                ))
                break

    if compiled_allow:
        filtered: list[Finding] = []
        for f in findings:
            if any(rx.search(f.snippet) for rx in compiled_allow):
                continue
            filtered.append(f)
        findings = filtered

    return ScanResult(verdict=_determine_verdict(findings), findings=findings)
