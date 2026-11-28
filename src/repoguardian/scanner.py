
from pathlib import Path

from .rules import scan_file

EXCLUDED = {".git", ".venv", "venv", "__pycache__"}


def scan(target):
    target = Path(target)

    if target.is_file():
        files = [target] if target.suffix == ".py" else []
    elif target.is_dir():
        files = sorted(
            path
            for path in target.rglob("*.py")
            if not any(part in EXCLUDED for part in path.parts)
        )
    else:
        raise FileNotFoundError(f"Target does not exist: {target}")

    findings = []

    for path in files:
        findings.extend(scan_file(path))

    return len(files), findings
