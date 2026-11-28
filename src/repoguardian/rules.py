import ast
from pathlib import Path
from .models import Finding

class RuleVisitor(ast.NodeVisitor):
    def __init__(self, path):
        self.path = path
        self.findings = []

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            self.findings.append(Finding(
                "RG-PY001", "HIGH",
                "Dynamic code execution detected",
                str(self.path), node.lineno,
                "Avoid eval/exec; use safe alternatives."
            ))
        self.generic_visit(node)

def scan_file(path):
    path = Path(path)
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except (OSError, UnicodeError, SyntaxError):
        return []

    visitor = RuleVisitor(path)
    visitor.visit(tree)
    return visitor.findings
