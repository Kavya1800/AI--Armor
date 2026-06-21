"""
Enhanced Static Security Vulnerability Scanner
Supports Python and JavaScript/TypeScript source code.
"""

import ast
import re
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple
from enum import Enum
from db import log_scan


# ─────────────────────────── Data Models ────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


@dataclass
class Vulnerability:
    line: int
    severity: Severity
    type: str
    code_snippet: str
    variable_name: str
    description: str = ""
    recommendation: str = ""
    cwe: str = ""          # CWE identifier, e.g. "CWE-798"
    confidence: str = "HIGH"   # HIGH / MEDIUM / LOW

    def __hash__(self):
        return hash((self.line, self.type))

    def __eq__(self, other):
        return (self.line, self.type) == (other.line, other.type)


# ──────────────────────────── Patterns ──────────────────────────────────────

# Secret-bearing variable name keywords
SECRET_VAR_PATTERNS: List[str] = [
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "token", "auth_token", "access_key", "private_key", "db_pass",
    "db_password", "secret_key", "aws_key", "aws_secret", "google_key",
    "client_secret", "client_key", "jwt_secret", "encryption_key",
    "signing_key", "session_key", "master_key", "bearer",
]

# High-entropy string detection threshold
ENTROPY_THRESHOLD = 3.8   # bits per character (typical for random secrets)
MIN_SECRET_LEN   = 8

# Dangerous built-in / stdlib calls
DANGEROUS_CALLS: Set[str] = {"eval", "exec", "compile", "__import__"}
CMD_INJECTION_CALLS: Set[Tuple[str, str]] = {
    ("os", "system"), ("os", "popen"), ("commands", "getoutput"),
    ("subprocess", "call"), ("subprocess", "Popen"),
    ("subprocess", "run"),   # only risky when shell=True
}
UNSAFE_DESER: Set[Tuple[str, str]] = {
    ("pickle", "load"), ("pickle", "loads"),
    ("yaml", "load"),          # safe variant is yaml.safe_load
    ("marshal", "loads"),
    ("shelve", "open"),
}
WEAK_HASH: Set[str] = {"md5", "sha1", "sha"}
WEAK_CRYPTO: Set[str] = {"DES", "RC4", "RC2", "Blowfish", "3DES"}


# ─────────────────────────── Helpers ─────────────────────────────────────────

def _shannon_entropy(text: str) -> float:
    """Return Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    total = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        if p > 0:
            import math
            entropy -= p * math.log2(p)
    return entropy


def _looks_like_placeholder(value: str) -> bool:
    """Return True if the value is obviously a placeholder, not a real secret."""
    placeholders = {
        "", "none", "null", "undefined", "todo", "fixme", "changeme",
        "your_secret_here", "insert_here", "example", "test", "dummy",
        "replace_me", "xxx", "<secret>", "<token>", "<password>",
        "1234", "password", "secret", "pass", "qwerty", "admin",
    }
    return value.strip().lower() in placeholders or value.startswith("<") and value.endswith(">")


def _is_high_entropy_secret(value: str) -> bool:
    """Heuristic: long, high-entropy string is likely a real secret."""
    if len(value) < MIN_SECRET_LEN:
        return False
    if _looks_like_placeholder(value):
        return False
    return _shannon_entropy(value) >= ENTROPY_THRESHOLD


def _deduplicate(vulns: List[Vulnerability]) -> List[Vulnerability]:
    seen: Set[Tuple[int, str]] = set()
    out: List[Vulnerability] = []
    for v in vulns:
        key = (v.line, v.type)
        if key not in seen:
            seen.add(key)
            out.append(v)
    return sorted(out, key=lambda x: (x.line, x.severity.value))


# ─────────────────────────── AST Visitors ────────────────────────────────────

class PythonASTVisitor(ast.NodeVisitor):
    """Walk a Python AST and collect security vulnerabilities."""

    def __init__(self, source_lines: List[str]):
        self.lines = source_lines
        self.vulns: List[Vulnerability] = []
        self._import_aliases: dict = {}   # alias -> real module
        self._sql_param_safe: bool = False

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add(self, v: Vulnerability):
        self.vulns.append(v)

    # ── Import tracking ───────────────────────────────────────────────────
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self._import_aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            key = alias.asname or alias.name
            self._import_aliases[key] = f"{module}.{alias.name}"
        self.generic_visit(node)

    # ── Hardcoded credentials ─────────────────────────────────────────────
    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            self._check_credential_assignment(node, target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value:
            self._check_credential_assignment(node, node.target)
        self.generic_visit(node)

    def _check_credential_assignment(self, node, target):
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr

        if not name:
            return

        val_node = node.value if isinstance(node, ast.AnnAssign) else node.value
        if not isinstance(val_node, ast.Constant):
            return
        value = str(val_node.value)

        var_lower = name.lower()
        is_secret_name = any(p in var_lower for p in SECRET_VAR_PATTERNS)
        high_entropy   = _is_high_entropy_secret(value)

        if is_secret_name and len(value) > 3 and not _looks_like_placeholder(value):
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.CRITICAL,
                type="hardcoded_credential",
                code_snippet=self._snippet(node.lineno),
                variable_name=name,
                description=f"Variable '{name}' appears to contain a hardcoded secret.",
                recommendation="Move secrets to environment variables or a secrets manager (e.g. AWS Secrets Manager, HashiCorp Vault).",
                cwe="CWE-798",
                confidence="HIGH",
            ))
        elif high_entropy and len(value) >= 20:
            # Even if the var name looks innocent, a long high-entropy string is suspicious
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.HIGH,
                type="high_entropy_string",
                code_snippet=self._snippet(node.lineno),
                variable_name=name,
                description="High-entropy string literal may be a hardcoded secret or key.",
                recommendation="Verify this is not a secret. If it is, move it to a secrets manager.",
                cwe="CWE-798",
                confidence="MEDIUM",
            ))

    # ── Dangerous call sites ──────────────────────────────────────────────
    def visit_Call(self, node: ast.Call):
        func = node.func

        # eval / exec / compile / __import__
        if isinstance(func, ast.Name) and func.id in DANGEROUS_CALLS:
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.CRITICAL,
                type="code_injection_risk",
                code_snippet=self._snippet(node.lineno),
                variable_name=func.id,
                description=f"Use of '{func.id}' can allow arbitrary code execution if input is not sanitised.",
                recommendation=f"Avoid '{func.id}'. Use structured data (JSON, AST literal_eval) instead.",
                cwe="CWE-94",
            ))

        # attr-style: module.func()
        elif isinstance(func, ast.Attribute):
            obj_name = getattr(func.value, 'id', None)
            method   = func.attr
            pair     = (obj_name, method)

            # Command injection
            if pair in CMD_INJECTION_CALLS:
                shell_true = any(
                    (isinstance(kw.value, ast.Constant) and kw.value.value is True)
                    for kw in node.keywords if kw.arg == "shell"
                )
                sev = Severity.CRITICAL if shell_true or obj_name == "os" else Severity.HIGH
                self._add(Vulnerability(
                    line=node.lineno,
                    severity=sev,
                    type="command_injection_risk",
                    code_snippet=self._snippet(node.lineno),
                    variable_name=f"{obj_name}.{method}",
                    description=f"'{obj_name}.{method}' can allow shell command injection, especially with shell=True.",
                    recommendation="Pass commands as a list, set shell=False, validate/sanitise all inputs.",
                    cwe="CWE-78",
                ))

            # Unsafe deserialisation
            elif pair in UNSAFE_DESER:
                if not (obj_name == "yaml" and method == "safe_load"):
                    self._add(Vulnerability(
                        line=node.lineno,
                        severity=Severity.HIGH,
                        type="unsafe_deserialization",
                        code_snippet=self._snippet(node.lineno),
                        variable_name=f"{obj_name}.{method}",
                        description=f"'{obj_name}.{method}' deserialises untrusted data and can lead to RCE.",
                        recommendation="Use safe alternatives: json, yaml.safe_load, or validate data before deserialising.",
                        cwe="CWE-502",
                    ))

            # Weak hash
            elif obj_name == "hashlib" and method in WEAK_HASH:
                self._add(Vulnerability(
                    line=node.lineno,
                    severity=Severity.MEDIUM,
                    type="weak_cryptography",
                    code_snippet=self._snippet(node.lineno),
                    variable_name=f"hashlib.{method}",
                    description=f"'{method}' is cryptographically weak and collision-prone.",
                    recommendation="Use SHA-256 or SHA-3 for hashing; bcrypt/argon2 for passwords.",
                    cwe="CWE-327",
                ))

            # yaml.load without Loader
            elif obj_name == "yaml" and method == "load":
                self._add(Vulnerability(
                    line=node.lineno,
                    severity=Severity.HIGH,
                    type="unsafe_yaml_load",
                    code_snippet=self._snippet(node.lineno),
                    variable_name="yaml.load",
                    description="yaml.load() without an explicit safe Loader can deserialise arbitrary Python objects.",
                    recommendation="Replace with yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
                    cwe="CWE-502",
                ))

        # hashlib.new('md5', ...)  style
        elif isinstance(func, ast.Attribute) and func.attr == "new":
            if node.args and isinstance(node.args[0], ast.Constant):
                alg = str(node.args[0].value).lower()
                if alg in WEAK_HASH:
                    self._add(Vulnerability(
                        line=node.lineno,
                        severity=Severity.MEDIUM,
                        type="weak_cryptography",
                        code_snippet=self._snippet(node.lineno),
                        variable_name=f"hashlib.new('{alg}')",
                        description=f"Algorithm '{alg}' is weak.",
                        recommendation="Use SHA-256/SHA-3.",
                        cwe="CWE-327",
                    ))

        self.generic_visit(node)

    # ── SQL injection (string concatenation / format into SQL) ────────────
    SQL_KEYWORDS = re.compile(
        r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION)\b', re.I
    )

    def visit_JoinedStr(self, node: ast.JoinedStr):  # f-strings
        # Reconstruct the f-string template to check for SQL keywords
        parts = []
        has_var = False
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            else:
                has_var = True
                parts.append("?")
        template = "".join(parts)
        if has_var and self.SQL_KEYWORDS.search(template):
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.CRITICAL,
                type="sql_injection",
                code_snippet=self._snippet(node.lineno),
                variable_name="f-string SQL",
                description="SQL query built with an f-string and a variable — classic SQL injection vector.",
                recommendation="Use parameterised queries / prepared statements with placeholder binding.",
                cwe="CWE-89",
            ))
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp):  # "SELECT … " % var  or  "…" + var
        if isinstance(node.op, (ast.Mod, ast.Add)):
            # collect all string constants on the left spine
            left_str = self._extract_string(node.left)
            if left_str and self.SQL_KEYWORDS.search(left_str):
                self._add(Vulnerability(
                    line=node.lineno,
                    severity=Severity.CRITICAL,
                    type="sql_injection",
                    code_snippet=self._snippet(node.lineno),
                    variable_name="string SQL",
                    description="SQL query built via string concatenation or % formatting — SQL injection risk.",
                    recommendation="Use parameterised queries.",
                    cwe="CWE-89",
                ))
        self.generic_visit(node)

    def _extract_string(self, node) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp):
            left = self._extract_string(node.left)
            right = self._extract_string(node.right)
            if left:
                return left
            if right:
                return right
        return None

    # ── assert used for security checks ──────────────────────────────────
    def visit_Assert(self, node: ast.Assert):
        snippet = self._snippet(node.lineno).lower()
        if any(w in snippet for w in ("auth", "permission", "admin", "role", "access")):
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.HIGH,
                type="assert_used_for_security",
                code_snippet=self._snippet(node.lineno),
                variable_name="assert",
                description="assert statements are stripped when Python runs with -O optimisations.",
                recommendation="Replace with explicit if/raise checks for security-critical conditions.",
                cwe="CWE-617",
            ))
        self.generic_visit(node)

    # ── Binding to 0.0.0.0 ────────────────────────────────────────────────
    def visit_Constant(self, node: ast.Constant):
        if node.value == "0.0.0.0":
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.MEDIUM,
                type="binding_all_interfaces",
                code_snippet=self._snippet(node.lineno),
                variable_name="0.0.0.0",
                description="Binding to 0.0.0.0 exposes the service on all network interfaces.",
                recommendation="Bind to 127.0.0.1 unless external access is explicitly required.",
                cwe="CWE-605",
            ))
        self.generic_visit(node)

    # ── TLS / SSL: verify=False, check_hostname=False ─────────────────────
    def visit_keyword(self, node: ast.keyword):
        if node.arg in ("verify", "check_hostname", "cert_reqs") and \
                isinstance(node.value, ast.Constant) and node.value.value is False:
            self._add(Vulnerability(
                line=node.lineno,
                severity=Severity.HIGH,
                type="tls_verification_disabled",
                code_snippet=self._snippet(node.lineno),
                variable_name=node.arg,
                description=f"TLS/SSL verification disabled via '{node.arg}=False' — vulnerable to MITM attacks.",
                recommendation="Always validate TLS certificates. Remove or set to True.",
                cwe="CWE-295",
            ))
        self.generic_visit(node)

    # ── random used for security ──────────────────────────────────────────
    SECURE_RANDOM_KEYWORDS = re.compile(r'(token|nonce|csrf|session|otp|salt|key)', re.I)

    def visit_Attribute(self, node: ast.Attribute):
        if (
            isinstance(node.value, ast.Name) and node.value.id == "random"
            and node.attr in ("random", "randint", "choice", "randrange", "shuffle")
        ):
            snippet = self._snippet(node.lineno)
            if self.SECURE_RANDOM_KEYWORDS.search(snippet):
                self._add(Vulnerability(
                    line=node.lineno,
                    severity=Severity.HIGH,
                    type="weak_random_for_security",
                    code_snippet=snippet,
                    variable_name=f"random.{node.attr}",
                    description="The 'random' module is not cryptographically secure and must not be used for security tokens.",
                    recommendation="Use secrets.token_hex(), secrets.token_urlsafe(), or os.urandom().",
                    cwe="CWE-338",
                ))
        self.generic_visit(node)


# ─────────────────────────── Regex-based scans ───────────────────────────────

_REGEX_RULES = [
    # ── Credentials ──────────────────────────────────────────────────────
    {
        "pattern": re.compile(
            r'(?:password|passwd|pwd|secret|api[_-]?key|token|auth|apikey)\s*[:=]\s*["\'](?P<val>[^"\']{4,})["\']',
            re.IGNORECASE
        ),
        "severity": Severity.CRITICAL,
        "type": "hardcoded_credential",
        "description": "Hardcoded credential found in string literal.",
        "recommendation": "Use environment variables or a secrets manager.",
        "cwe": "CWE-798",
    },
    # AWS access key pattern
    {
        "pattern": re.compile(r'\b(AKIA|ASIA|AROA)[A-Z0-9]{16}\b'),
        "severity": Severity.CRITICAL,
        "type": "aws_key_exposed",
        "description": "AWS access key ID found in source.",
        "recommendation": "Revoke immediately and rotate. Never commit AWS keys.",
        "cwe": "CWE-798",
    },
    # Generic high-entropy hex/base64 blob
    {
        "pattern": re.compile(r'["\']([A-Za-z0-9+/=]{32,})["\']'),
        "severity": Severity.MEDIUM,
        "type": "possible_hardcoded_token",
        "description": "Long base64/hex blob that may be a hardcoded token or key.",
        "recommendation": "Verify it is not a secret. If it is, move it to a secrets manager.",
        "cwe": "CWE-798",
        "confidence": "LOW",
    },
    # ── Debug flags ────────────────────────────────────────────────────
    {
        "pattern": re.compile(r'\bDEBUG\s*=\s*True\b', re.IGNORECASE),
        "severity": Severity.MEDIUM,
        "type": "debug_enabled",
        "description": "DEBUG=True can expose sensitive stack traces and configuration in production.",
        "recommendation": "Ensure DEBUG=False in production. Control via environment variable.",
        "cwe": "CWE-215",
    },
    # ── Insecure HTTP ──────────────────────────────────────────────────
    {
        "pattern": re.compile(r'http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[\w.\-]+', re.IGNORECASE),
        "severity": Severity.MEDIUM,
        "type": "insecure_http",
        "description": "Plain HTTP used for external URL — data transmitted without TLS encryption.",
        "recommendation": "Replace with HTTPS.",
        "cwe": "CWE-319",
    },
    # ── TLS/SSL bad flags (regex for JS or config files) ──────────────
    {
        "pattern": re.compile(r'rejectUnauthorized\s*:\s*false', re.IGNORECASE),
        "severity": Severity.HIGH,
        "type": "tls_verification_disabled",
        "description": "rejectUnauthorized: false disables TLS cert verification in Node.js — MITM risk.",
        "recommendation": "Remove this option or set it to true.",
        "cwe": "CWE-295",
    },
    {
        "pattern": re.compile(r'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']0["\']', re.IGNORECASE),
        "severity": Severity.HIGH,
        "type": "tls_verification_disabled",
        "description": "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification globally.",
        "recommendation": "Remove this setting.",
        "cwe": "CWE-295",
    },
    # ── Command injection in JS ────────────────────────────────────────
    {
        "pattern": re.compile(r'\bexec\s*\(\s*`[^`]*\$\{', re.IGNORECASE),
        "severity": Severity.CRITICAL,
        "type": "command_injection_risk",
        "description": "exec() called with a template literal containing a variable — command injection risk.",
        "recommendation": "Use execFile() with an argument array; validate all inputs.",
        "cwe": "CWE-78",
    },
    # ── SQL injection (JS/TS) ─────────────────────────────────────────
    {
        "pattern": re.compile(
            r'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^;]*\$\{',
            re.IGNORECASE
        ),
        "severity": Severity.CRITICAL,
        "type": "sql_injection",
        "description": "SQL query contains a template literal variable — SQL injection risk.",
        "recommendation": "Use parameterised queries or an ORM.",
        "cwe": "CWE-89",
    },
    # ── Weak crypto (JS) ──────────────────────────────────────────────
    {
        "pattern": re.compile(r"""createCipher\s*\(\s*['"](?:des|rc4|rc2)['"']""", re.IGNORECASE),
        "severity": Severity.HIGH,
        "type": "weak_cryptography",
        "description": "Weak symmetric cipher (DES/RC4/RC2) used.",
        "recommendation": "Use AES-256-GCM or ChaCha20-Poly1305.",
        "cwe": "CWE-327",
    },
    # ── eval in JS ─────────────────────────────────────────────────────
    {
        "pattern": re.compile(r'\beval\s*\('),
        "severity": Severity.CRITICAL,
        "type": "code_injection_risk",
        "description": "eval() can execute arbitrary code if input is user-controlled.",
        "recommendation": "Avoid eval(). Use JSON.parse() for data or structured alternatives.",
        "cwe": "CWE-94",
    },
    # ── innerHTML / document.write (XSS) ─────────────────────────────
    {
        "pattern": re.compile(r'\.innerHTML\s*=|document\.write\s*\('),
        "severity": Severity.HIGH,
        "type": "xss_risk",
        "description": "innerHTML assignment or document.write can introduce XSS if content is user-controlled.",
        "recommendation": "Use textContent, createElement, or a trusted sanitiser like DOMPurify.",
        "cwe": "CWE-79",
    },
    # ── Insecure cookie flags ─────────────────────────────────────────
    {
        "pattern": re.compile(r'[Ss]et-?[Cc]ookie\s*:(?!.*\bHttpOnly\b)', re.IGNORECASE),
        "severity": Severity.MEDIUM,
        "type": "cookie_missing_httponly",
        "description": "Cookie set without HttpOnly flag — accessible via JavaScript (XSS risk).",
        "recommendation": "Add HttpOnly (and Secure, SameSite) flags to all session cookies.",
        "cwe": "CWE-1004",
    },
    # ── Path traversal ────────────────────────────────────────────────
    {
        "pattern": re.compile(r'open\s*\(\s*(?:request\.|req\.|params\.|user_input)', re.IGNORECASE),
        "severity": Severity.HIGH,
        "type": "path_traversal",
        "description": "File open with a user-supplied path may allow path traversal (../../etc/passwd).",
        "recommendation": "Use os.path.abspath + os.path.commonpath to jail the path, or a whitelist of allowed filenames.",
        "cwe": "CWE-22",
    },
    # ── SSRF indicators ───────────────────────────────────────────────
    {
        "pattern": re.compile(
            r'(?:requests\.get|requests\.post|urllib\.request\.urlopen|fetch)\s*\('
            r'[^)]*(?:request\.|req\.|params\.|user_input|input\()',
            re.IGNORECASE
        ),
        "severity": Severity.HIGH,
        "type": "ssrf_risk",
        "description": "HTTP request made with a user-controlled URL — Server-Side Request Forgery risk.",
        "recommendation": "Validate and whitelist target URLs; block internal IP ranges.",
        "cwe": "CWE-918",
    },
    # ── Logging sensitive data ────────────────────────────────────────
    {
        "pattern": re.compile(
            r'(?:print|log(?:ging)?\.(?:info|debug|warning|error|critical))\s*\([^)]*'
            r'(?:password|secret|token|api_key|credit_card)',
            re.IGNORECASE
        ),
        "severity": Severity.MEDIUM,
        "type": "sensitive_data_logged",
        "description": "Potentially sensitive value (password, token, etc.) passed to a logging call.",
        "recommendation": "Never log credentials. Use structured logging with field-level redaction.",
        "cwe": "CWE-532",
    },
    # ── Timing-attack-prone string compare ───────────────────────────
    {
        "pattern": re.compile(
            r'(?:token|secret|password|hmac|signature)\s*==\s*|==\s*(?:token|secret|password)',
            re.IGNORECASE
        ),
        "severity": Severity.MEDIUM,
        "type": "timing_attack_risk",
        "description": "Direct == comparison of secrets is vulnerable to timing attacks.",
        "recommendation": "Use hmac.compare_digest() (Python) or crypto.timingSafeEqual() (Node.js).",
        "cwe": "CWE-208",
    },
    # ── Use of shell=True ─────────────────────────────────────────────
    {
        "pattern": re.compile(r'shell\s*=\s*True'),
        "severity": Severity.HIGH,
        "type": "shell_injection_risk",
        "description": "subprocess called with shell=True — allows shell meta-character injection.",
        "recommendation": "Set shell=False and pass arguments as a list.",
        "cwe": "CWE-78",
    },
    # ── TODO / FIXME security notes ───────────────────────────────────
    {
        "pattern": re.compile(r'#\s*(?:TODO|FIXME|HACK|XXX)[^\n]*(?:auth|security|password|secret|bypass|skip)', re.IGNORECASE),
        "severity": Severity.LOW,
        "type": "security_todo",
        "description": "TODO/FIXME comment mentions a security-sensitive topic — may indicate incomplete security control.",
        "recommendation": "Address this before shipping to production.",
        "cwe": "CWE-1059",
        "confidence": "LOW",
    },
]


def _run_regex_scans(lines: List[str]) -> List[Vulnerability]:
    vulns: List[Vulnerability] = []
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            # Still check comments for TODO/FIXME security notes
            pass
        for rule in _REGEX_RULES:
            m = rule["pattern"].search(line)
            if not m:
                continue

            # For possible_hardcoded_token — apply entropy check on matched group
            if rule["type"] == "possible_hardcoded_token":
                candidate = m.group(1) if m.lastindex else m.group(0)
                if not _is_high_entropy_secret(candidate):
                    continue

            vulns.append(Vulnerability(
                line=i,
                severity=rule["severity"],
                type=rule["type"],
                code_snippet=stripped,
                variable_name=rule.get("variable_name", ""),
                description=rule.get("description", ""),
                recommendation=rule.get("recommendation", ""),
                cwe=rule.get("cwe", ""),
                confidence=rule.get("confidence", "HIGH"),
            ))
    return vulns


# ─────────────────────────── Public API ──────────────────────────────────────

def scan_code(source: str, filename: str = "") -> List[Vulnerability]:
    """
    Scan source code for security vulnerabilities.

    Parameters
    ----------
    source   : Source code string.
    filename : Original filename (used only for labelling; not required).

    Returns
    -------
    Deduplicated, sorted list of Vulnerability instances.
    """
    vulns: List[Vulnerability] = []
    lines = source.splitlines()

    # ── AST analysis (Python only) ────────────────────────────────────
    is_python = filename.endswith((".py", "")) or not filename.endswith(
        (".js", ".ts", ".jsx", ".tsx")
    )

    if is_python:
        try:
            tree = ast.parse(source)
            visitor = PythonASTVisitor(lines)
            visitor.visit(tree)
            vulns.extend(visitor.vulns)
        except SyntaxError:
            pass  # Not valid Python — fall through to regex only

    # ── Regex scans (language-agnostic) ──────────────────────────────
    vulns.extend(_run_regex_scans(lines))

    result = _deduplicate(vulns)

    # ── Audit Logging ────────────────────────────────────────────────
    try:
        log_scan(
            filename=filename or "stdin",
            vuln_count=len(result),
            policy_status=(
                "FAIL"
                if any(
                    v.severity in (Severity.CRITICAL, Severity.HIGH)
                    for v in result
                )
                else "PASS"
            ),
        )
    except Exception:
        # Logging failure should never break scanning
        pass

    return result


# ─────────────────────────── CLI entry point ─────────────────────────────────

def _format_report(vulns: List[Vulnerability], filename: str) -> str:
    SEV_ICON = {
        Severity.CRITICAL: "🔴",
        Severity.HIGH:     "🟠",
        Severity.MEDIUM:   "🟡",
        Severity.LOW:      "🔵",
        Severity.INFO:     "⚪",
    }
    lines = [f"\n{'='*70}", f"  Security Scan Report — {filename or 'stdin'}", f"{'='*70}\n"]

    if not vulns:
        lines.append("  ✅  No vulnerabilities detected.\n")
        return "\n".join(lines)

    counts = {}
    for v in vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1

    summary = "  Summary: " + "  |  ".join(
        f"{SEV_ICON[s]} {s.value}: {counts[s]}"
        for s in Severity
        if s in counts
    )
    lines.append(summary)
    lines.append(f"  Total: {len(vulns)} issue(s)\n")
    lines.append("-" * 70)

    for v in vulns:
        icon = SEV_ICON.get(v.severity, "❓")
        lines.append(f"\n  {icon} [{v.severity.value}] {v.type.upper()}")
        if v.cwe:
            lines.append(f"     CWE        : {v.cwe}")
        lines.append(f"     Line       : {v.line}")
        lines.append(f"     Confidence : {v.confidence}")
        if v.variable_name:
            lines.append(f"     Identifier : {v.variable_name}")
        lines.append(f"     Snippet    : {v.code_snippet[:120]}")
        if v.description:
            lines.append(f"     Detail     : {v.description}")
        if v.recommendation:
            lines.append(f"     Fix        : {v.recommendation}")

    lines.append("\n" + "=" * 70 + "\n")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python scanner.py <file.py|file.js> [file2 ...]")
        sys.exit(1)

    exit_code = 0
    for path in sys.argv[1:]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                source = fh.read()
        except OSError as exc:
            print(f"Cannot read {path}: {exc}", file=sys.stderr)
            continue

        findings = scan_code(source, filename=path)
        print(_format_report(findings, path))

        if any(v.severity in (Severity.CRITICAL, Severity.HIGH) for v in findings):
            exit_code = 1

    sys.exit(exit_code)