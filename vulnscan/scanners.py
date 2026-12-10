"""The three scanners: hardcoded secrets, insecure Python code, vulnerable dependencies."""
import ast
import json
import re
import urllib.request
from dataclasses import dataclass, asdict
from pathlib import Path

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".env", ".yml", ".yaml", ".json", ".ini", ".cfg", ".toml", ".conf", ".sh", ".txt", ".properties"}


@dataclass
class Finding:
    scanner: str
    rule: str
    severity: str
    file: str
    line: int
    message: str
    cwe: str = ""

    def to_dict(self):
        return asdict(self)


def iter_files(root: Path, suffixes=None):
    for p in sorted(root.rglob("*")):
        if p.is_file() and not (set(p.relative_to(root).parts[:-1]) & SKIP_DIRS):
            if suffixes is None or p.suffix in suffixes or p.name in suffixes:
                yield p


# ---------------------------------------------------------------- secrets
SECRET_RULES = [
    ("aws-access-key", "CRITICAL", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key ID"),
    ("private-key", "CRITICAL", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private key block"),
    ("github-token", "HIGH", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    ("slack-token", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    ("jwt", "MEDIUM", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JSON Web Token"),
    ("hardcoded-password", "HIGH",
     re.compile(r"""(?i)\b(password|passwd|pwd|secret|api_?key|token)\b\s*[:=]\s*["'][^"'\s]{6,}["']"""),
     "Hardcoded credential"),
]


def mask(text: str) -> str:
    return text[:4] + "*" * max(0, len(text) - 8) + text[-4:] if len(text) > 8 else "****"


def scan_secrets(root: Path):
    out = []
    for f in iter_files(root, TEXT_SUFFIXES):
        try:
            lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            for rule, sev, rx, label in SECRET_RULES:
                m = rx.search(line)
                if m:
                    # never print the secret itself in a report
                    out.append(Finding("secrets", rule, sev, str(f.relative_to(root)), n,
                                       f"{label} found: {mask(m.group(0))}", "CWE-798"))
    return out


# ---------------------------------------------------------------- insecure code (Python AST)
def _call_name(node: ast.Call) -> str:
    f = node.func
    parts = []
    while isinstance(f, ast.Attribute):
        parts.append(f.attr)
        f = f.value
    if isinstance(f, ast.Name):
        parts.append(f.id)
    return ".".join(reversed(parts))


def _kw(node: ast.Call, name: str):
    for k in node.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_const(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value == value


def _check_call(node: ast.Call):
    """Yield (rule, severity, message, cwe) for one call node."""
    name = _call_name(node)
    short = name.rsplit(".", 1)[-1]
    if name in ("eval", "exec"):
        yield "eval-exec", "HIGH", f"Use of {name}() can execute arbitrary code", "CWE-95"
    if name.startswith("subprocess.") and _is_const(_kw(node, "shell"), True):
        yield "subprocess-shell", "HIGH", f"{name}(shell=True) allows command injection", "CWE-78"
    if name in ("os.system", "os.popen"):
        yield "os-command", "MEDIUM", f"{name}() runs a shell command; prefer subprocess with a list", "CWE-78"
    if name in ("pickle.loads", "pickle.load", "marshal.loads"):
        yield "unsafe-deserialization", "HIGH", f"{name}() on untrusted data can execute code", "CWE-502"
    if name == "yaml.load":
        loader = _kw(node, "Loader")
        if loader is None or "Safe" not in ast.unparse(loader):
            yield "yaml-load", "HIGH", "yaml.load() without SafeLoader can execute code", "CWE-502"
    if name in ("hashlib.md5", "hashlib.sha1"):
        yield "weak-hash", "MEDIUM", f"{name}() is a weak hash for security use", "CWE-327"
    if short in ("get", "post", "put", "delete", "patch", "request") and name.split(".")[0] in ("requests", "httpx") \
            and _is_const(_kw(node, "verify"), False):
        yield "tls-verify-off", "HIGH", f"{name}(verify=False) disables TLS certificate checks", "CWE-295"
    if short == "run" and _is_const(_kw(node, "debug"), True):
        yield "debug-mode", "MEDIUM", "App started with debug=True", "CWE-489"
    if short in ("execute", "executemany") and node.args:
        q = node.args[0]
        if isinstance(q, ast.JoinedStr) or (isinstance(q, ast.BinOp) and isinstance(q.op, (ast.Add, ast.Mod))) \
                or (isinstance(q, ast.Call) and _call_name(q).endswith("format")):
            yield "sql-injection", "HIGH", "SQL built with string formatting; use parameters", "CWE-89"


def scan_code(root: Path):
    out = []
    for f in iter_files(root, {".py"}):
        rel = str(f.relative_to(root))
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"), filename=rel)
        except SyntaxError as e:
            out.append(Finding("code", "parse-error", "LOW", rel, e.lineno or 0, f"Could not parse: {e.msg}"))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for rule, sev, msg, cwe in _check_call(node):
                    out.append(Finding("code", rule, sev, rel, node.lineno, msg, cwe))
            elif isinstance(node, ast.Assert):
                pass  # asserts are fine in tests; not flagged to keep noise down
    return out


# ---------------------------------------------------------------- dependencies (OSV.dev)
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)")
OSV_URL = "https://api.osv.dev/v1/querybatch"


def parse_requirements(root: Path):
    """Return [(file, line, package, version)] for pinned (==) requirements."""
    pins = []
    for f in iter_files(root, None):
        if f.name.startswith("requirements") and f.suffix == ".txt":
            for n, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                m = REQ_LINE.match(line.split("#", 1)[0])
                if m:
                    pins.append((str(f.relative_to(root)), n, m.group(1).lower(), m.group(2)))
    return pins


def _severity_from_osv(vuln: dict) -> str:
    sev = (vuln.get("database_specific") or {}).get("severity", "")
    sev = str(sev).upper()
    if sev == "MODERATE":
        return "MEDIUM"
    return sev if sev in SEVERITIES else "MEDIUM"


def query_osv(pins, fetch=None):
    """Ask OSV.dev which pinned packages have known vulnerabilities.
    `fetch` is injectable so tests run offline."""
    if not pins:
        return []
    body = {"queries": [{"package": {"name": p, "ecosystem": "PyPI"}, "version": v} for _, _, p, v in pins]}
    if fetch is None:
        def fetch(payload):
            req = urllib.request.Request(OSV_URL, data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
    results = fetch(body).get("results", [])
    out = []
    for (file, line, pkg, ver), res in zip(pins, results):
        for v in res.get("vulns", []):
            vid = v.get("id", "?")
            # querybatch returns ids only; severity/summary need a detail lookup
            detail = v if "summary" in v or "database_specific" in v else {}
            out.append(Finding("dependencies", vid, _severity_from_osv(detail) if detail else "HIGH",
                               file, line, f"{pkg}=={ver} is affected by {vid}"
                               + (f": {detail['summary']}" if detail.get("summary") else ""),
                               ""))
    return out


def scan_dependencies(root: Path, offline=False, fetch=None):
    pins = parse_requirements(root)
    if offline or not pins:
        return []
    return query_osv(pins, fetch)
