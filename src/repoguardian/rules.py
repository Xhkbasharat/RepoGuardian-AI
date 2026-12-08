
import ast
import re
from pathlib import Path

from .models import Finding

SECRET_PATTERNS = [
    (
        "RG-SEC001",
        "HIGH",
        re.compile(
            r"""(?i)\b(api[\_-]?key|secret[\_-]?key|access[\_-]?token|password)\b"""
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
    (
        "RG-SEC009",
        "HIGH",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"
        ),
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

SQL_KEYWORDS = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ")

OS_COMMAND_FUNCTIONS = {"system", "popen"}

SUBPROCESS_FUNCTIONS = {
    "run",
    "call",
    "Popen",
    "check_call",
    "check_output",
}

FILE_OPEN_FUNCTIONS = {"open"}

PATH_METHODS = {
    "open",
    "read_text",
    "read_bytes",
    "write_text",
    "write_bytes",
}


class RuleVisitor(ast.NodeVisitor):
    def __init__(self, path: Path):
        self.path = path
        self.findings = []
        self.path_variables = set()

    def add_finding(self, rule_id, severity, message, line, recommendation):
        self.findings.append(
            Finding(
                rule_id,
                severity,
                message,
                str(self.path),
                line,
                recommendation,
            )
        )

    def expression_contains_variable(self, node):
        return any(
            isinstance(child, ast.Name)
            and child.id in self.path_variables
            for child in ast.walk(node)
        )

    def visit_Assign(self, node):
        value = node.value

        risky_path = (
            isinstance(value, ast.Name)
            and value.id in self.path_variables
        ) or (
            isinstance(value, ast.BinOp)
            and isinstance(value.op, (ast.Add, ast.Div))
            and (
                self.expression_contains_variable(value)
                or isinstance(value.left, ast.Call)
            )
        )

        if isinstance(value, ast.Name) and value.id == "user_input":
            risky_path = True

        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
            risky_path = risky_path or any(
                isinstance(child, ast.Name)
                and child.id not in {"Path"}
                for child in ast.walk(value.right)
            )

        if risky_path:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.path_variables.add(target.id)

        # RG-SEC012: Insecure random number generation
        security_names = {
            "token",
            "reset_token",
            "password_reset_token",
            "auth_token",
            "access_token",
            "refresh_token",
            "session_token",
            "api_token",
            "csrf_token",
            "secret",
            "secret_key",
            "verification_code",
            "otp",
        }

        random_functions = {
            "randint",
            "randrange",
            "choice",
            "random",
        }

        sensitive_target = any(
            isinstance(target, ast.Name)
            and target.id.lower() in security_names
            for target in node.targets
        )

        if sensitive_target:
            for child in ast.walk(value):
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and child.func.attr in random_functions
                    and isinstance(child.func.value, ast.Name)
                    and child.func.value.id == "random"
                ):
                    self.add_finding(
                        "RG-SEC012",
                        "HIGH",
                        "Insecure random number generation used for a security-sensitive value",
                        child.lineno,
                        "Use Python's secrets module for security-sensitive tokens, codes, and secrets.",
                    )

        self.generic_visit(node)

    def visit_Call(self, node):
        # RG-PY001: Dynamic code execution
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            self.add_finding(
                "RG-PY001",
                "HIGH",
                "Dynamic code execution detected",
                node.lineno,
                "Avoid eval/exec; use safe alternatives.",
            )

        # RG-SEC003: Unsafe pickle deserialization
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"load", "loads"}
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "pickle"
        ):
            self.add_finding(
                "RG-SEC003",
                "HIGH",
                "Unsafe pickle deserialization detected",
                node.lineno,
                "Avoid loading untrusted pickle data; use a safer data format.",
            )

        # RG-SEC007: Unsafe YAML deserialization
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"load", "unsafe_load"}
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "yaml"
        ):
            safe_loader = False
            if node.func.attr == "load":
                loaders = [kw.value for kw in node.keywords if kw.arg == "Loader"]
                if len(node.args) > 1:
                    loaders.append(node.args[1])
                safe_loader = any(
                    isinstance(loader, ast.Attribute)
                    and loader.attr in {"SafeLoader", "CSafeLoader"}
                    and isinstance(loader.value, ast.Name)
                    and loader.value.id == "yaml"
                    for loader in loaders
                )
            if node.func.attr == "unsafe_load" or not safe_loader:
                self.add_finding(
                    "RG-SEC007",
                    "HIGH",
                    "Potentially unsafe YAML deserialization detected",
                    node.lineno,
                    "Use yaml.safe_load() when parsing untrusted YAML data.",
                )

        # RG-SEC008: Insecure TLS/SSL configuration
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"get", "post", "put", "patch", "delete", "head", "options", "request"}
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "requests"
        ):
            verify_disabled = any(
                keyword.arg == "verify"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in node.keywords
            )
            if verify_disabled:
                self.add_finding(
                    "RG-SEC008",
                    "HIGH",
                    "TLS certificate verification is disabled in an HTTP request",
                    node.lineno,
                    "Keep TLS certificate verification enabled. Do not use verify=False in production.",
                )

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "_create_unverified_context"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "ssl"
        ):
            self.add_finding(
                "RG-SEC008",
                "HIGH",
                "Unverified SSL context creation detected",
                node.lineno,
                "Use ssl.create_default_context() to verify TLS certificates.",
            )

        # RG-SEC010: Insecure cryptographic algorithms
        insecure_ciphers = {"DES", "ARC4", "Blowfish", "CAST", "IDEA"}
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "new"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in insecure_ciphers
        ):
            self.add_finding(
                "RG-SEC010",
                "HIGH",
                "Use of a weak or deprecated encryption algorithm detected",
                node.lineno,
                "Use a modern authenticated encryption algorithm such as AES-GCM.",
            )

        # RG-SEC011: Weak password hashing
        password_names = {
            "password",
            "passwd",
            "user_password",
            "password_hash",
            "pwd",
        }

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"sha256", "sha512"}
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "hashlib"
            and node.args
        ):
            password_input = any(
                isinstance(child, ast.Name)
                and child.id.lower() in password_names
                for child in ast.walk(node.args[0])
            )

            if password_input:
                self.add_finding(
                    "RG-SEC011",
                    "HIGH",
                    "Fast general-purpose hashing used for password storage",
                    node.lineno,
                    "Use Argon2id, scrypt, bcrypt, or PBKDF2 with an appropriate work factor and unique salt.",
                )

        # RG-SEC004: Weak hashing
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"md5", "sha1"}
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "hashlib"
        ):
            self.add_finding(
                "RG-SEC004",
                "MEDIUM",
                "Weak hashing algorithm detected",
                node.lineno,
                "Use SHA-256 or a stronger algorithm where cryptographic security is required.",
            )

        # RG-SEC005: Potential command injection through os functions
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in OS_COMMAND_FUNCTIONS
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
        ):
            self.add_finding(
                "RG-SEC005",
                "HIGH",
                "Potential command injection through os command execution",
                node.lineno,
                "Avoid passing untrusted input to os.system or os.popen. "
                "Prefer subprocess with an argument list and shell=False.",
            )

        # RG-SEC005: Potential command injection through subprocess shell=True
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in SUBPROCESS_FUNCTIONS
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
        ):
            shell_enabled = any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )

            if shell_enabled:
                self.add_finding(
                    "RG-SEC005",
                    "HIGH",
                    "Potential command injection through subprocess with shell=True",
                    node.lineno,
                    "Avoid shell=True when using untrusted input. "
                    "Pass commands as an argument list with shell=False.",
                )

        # RG-SEC006: Potential path traversal
        is_builtin_open = (
            isinstance(node.func, ast.Name)
            and node.func.id in FILE_OPEN_FUNCTIONS
        )

        is_path_method = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in PATH_METHODS
        )

        if (
            (is_builtin_open or is_path_method)
            and node.args
            and self.expression_contains_variable(node.args[0])
        ):
            self.add_finding(
                "RG-SEC006",
                "HIGH",
                "Potential path traversal through a variable file path",
                node.lineno,
                "Validate and constrain file paths to an approved base directory. "
                "Resolve paths and verify they remain within that directory.",
            )

        # RG-SEC002: SQL string formatting with .format()
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)
        ):
            query = node.func.value.value.upper()

            if any(keyword in query for keyword in SQL_KEYWORDS):
                self.add_finding(
                    "RG-SEC002",
                    "HIGH",
                    "Possible SQL injection through string formatting",
                    node.lineno,
                    "Use parameterized SQL queries instead of formatting query strings.",
                )

        self.generic_visit(node)

    def visit_BinOp(self, node):
        # RG-SEC002: SQL string concatenation or percent formatting
        if (
            isinstance(node.op, (ast.Mod, ast.Add))
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            query = node.left.value.upper()

            if any(keyword in query for keyword in SQL_KEYWORDS):
                self.add_finding(
                    "RG-SEC002",
                    "HIGH",
                    "Possible SQL injection through string construction",
                    node.lineno,
                    "Use parameterized SQL queries instead of string construction.",
                )

        self.generic_visit(node)

    def visit_JoinedStr(self, node):
        # RG-SEC002: SQL queries constructed with f-strings
        has_sql_keyword = any(
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and any(
                keyword in value.value.upper()
                for keyword in SQL_KEYWORDS
            )
            for value in node.values
        )

        has_variable = any(
            isinstance(value, ast.FormattedValue)
            for value in node.values
        )

        if has_sql_keyword and has_variable:
            self.add_finding(
                "RG-SEC002",
                "HIGH",
                "Possible SQL injection through f-string construction",
                node.lineno,
                "Use parameterized SQL queries instead of f-strings.",
            )

        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        # RG-PY005: Bare except
        if node.type is None:
            self.add_finding(
                "RG-PY005",
                "LOW",
                "Bare except catches every exception",
                node.lineno,
                "Catch specific exception types instead.",
            )

        self.generic_visit(node)


def scan_file(path):
    path = Path(path)

    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []

    findings = []

    # RG-SEC001: Hardcoded secrets
    for line_number, line in enumerate(source.splitlines(), start=1):
        for rule_id, severity, pattern in SECRET_PATTERNS:
            match = pattern.search(line)

            if not match:
                continue

            secret_value = (
                match.group(2) if match.lastindex else match.group(0)
            )

            normalized_secret = secret_value.lower()
            is_placeholder = normalized_secret in PLACEHOLDERS

            if rule_id == "RG-SEC009":
                is_placeholder = is_placeholder or any(
                    placeholder in normalized_secret
                    for placeholder in PLACEHOLDERS
                )

            if is_placeholder:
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

    # Run AST-based checks
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return findings

    visitor = RuleVisitor(path)
    visitor.visit(tree)
    findings.extend(visitor.findings)

    return findings
