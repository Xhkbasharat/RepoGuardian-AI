# Contributing

Thanks for helping improve RepoGuardian AI.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Adding a rule

1. Give the rule a stable ID (`RG-PY###`).
2. Add a focused detector in `src/repoguardian/rules.py`.
3. Include a clear explanation and actionable remediation.
4. Add positive and negative tests.
5. Update the rule list in the README.

## Pull requests

- Explain the problem and the proposed change.
- Link related issues.
- Include tests and documentation for behavior changes.
- Do not include real credentials, personal data, or private code.
