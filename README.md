# RepoGuardian AI

**A local-first code health scanner that finds risky Python patterns, explains findings, and exports review-ready reports.**

RepoGuardian is an open-source developer tool. The first release is deliberately deterministic: it uses Python's AST and lightweight pattern checks, so results are reproducible and do not require an API key.

> Status: MVP / early development. Findings are signals for human review, not proof of exploitability or a substitute for a security audit.

## Features

- Scan a Python file or repository.
- Detect selected risky patterns: `eval`/`exec`, `subprocess` with `shell=True`, disabled TLS verification, unsafe pickle loading, hard-coded credential-like strings, bare `except`, and mutable default arguments.
- Report file, line, rule ID, severity, and remediation guidance.
- Export Markdown or JSON reports.
- Run in CI with a non-zero exit code when high-severity findings are present.

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/YOUR-USERNAME/RepoGuardian-AI.git
cd RepoGuardian-AI
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
repoguardian scan .
```

Scan a path and write a Markdown report:

```bash
repoguardian scan ./src --format markdown --output report.md
```

Write JSON:

```bash
repoguardian scan . --format json --output report.json
```

Fail CI on high severity:

```bash
repoguardian scan . --fail-on high
```

## Example output

```text
RepoGuardian AI — scan complete
Files scanned: 12
Findings: 2

HIGH RG-PY001  src/example.py:14  Dynamic code execution via eval()
MED  RG-PY004  src/client.py:22   TLS certificate verification disabled
```

## What it does not do

- It does not execute the target code.
- It does not prove a vulnerability exists.
- It does not automatically modify files or open pull requests.
- It is not designed to scan systems you do not own or have permission to assess.

## Roadmap

- [x] Local Python scanner and report output
- [x] Unit tests and GitHub Actions CI
- [ ] Configurable rule packs
- [ ] SARIF output for GitHub Code Scanning
- [ ] Pull request review workflow
- [ ] Optional AI explanations with human approval
- [ ] Additional language support

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Please include a test for new rules and never submit real secrets or private source code in an issue.

## License

MIT. See [LICENSE](LICENSE).
