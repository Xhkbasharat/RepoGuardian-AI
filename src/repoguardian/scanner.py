from pathlib import Path
from .rules import scan_file

EXCLUDED = {".git", ".venv", "venv", "__pycache__"}

def scan(target):
    path = Path(target)

    if not path.exists():
        raise FileNotFoundError(path)

    files = [path] if path.is_file() and path.suffix == ".py" else (
        sorted(p for p in path.rglob("*.py")
               if not any(part in EXCLUDED for part in p.parts))
        if path.is_dir() else []
    )

    findings = []
    for file in files:
        findings.extend(scan_file(file))

    return len(files), findings
