
import ast
import re
from pathlib import Path

from .models import Finding

SECRET_PATTERNS = [
    (
        "RG-SEC001",
        "HIGH",
        re.compile(
            r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|password)\b"""
            r"""\s*[:=]\s*["']([^"']{8,})["']"""
        ),
    ),
    (
        "RG-SEC001",
        "HIGH",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "RG-SEC001",
        "HIGH",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ),
]

PLACEHOLDERS = {
    "your_api_key",
    "your_secret_key",
    "your_password",
    "change_me",
    "changeme",
    "example",
    "placeholder",
}


class RuleVisitor(ast.NodeVisitor):
    def __init__(self, path: Path):
        self.path = path
        self.findings = []

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            self.findings.append(
                Finding(
                    "RG-PY001",
                    "HIGH",
                    "Dynamic code execution detected",
                    str(self.path),
                    node.lineno,
                    "Avoid eval/exec; use safe alternatives.",
                )
            )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.type is None:
            self.findings.append(
                Finding(
                    "RG-PY005",
                    "LOW",
                    "Bare except catches every exception",
                    str(self.path),
                    node.lineno,
                    "Catch specific exception types instead.",
                )
            )
        self.generic_visit(node)


def scan_file(path):
    path = Path(path)

    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []

    findings = []

    for line_number, line in enumerate(source.splitlines(), start=1):
        for rule_id, severity, pattern in SECRET_PATTERNS:
            match = pattern.search(line)

            if not match:
                continue

            secret_value = match.group(2) if match.lastindex else match.group(0)

            if secret_value.lower() in PLACEHOLDERS:
                continue

            findings.append(
                Finding(
                    rule_id,
                    severity,
                    "Possible hardcoded secret detected",
                    str(path),
                    line_number,
                    "Move secrets to environment variables or a secret manager.",
                )
            )
            break

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return findings

    visitor = RuleVisitor(path)
    visitor.visit(tree)

    findings.extend(visitor.findings)
    return findings
