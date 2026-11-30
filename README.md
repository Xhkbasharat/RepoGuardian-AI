# RepoGuardian AI

**An AI-powered Python security and code health scanner that detects risky code patterns, explains vulnerabilities, and proposes secure fixes.**

RepoGuardian AI is an open-source developer tool that combines deterministic static analysis with optional Google Gemini AI assistance.

The scanner works locally without requiring an API key. AI-powered explanations and fix suggestions are optional.

> **Status:** MVP / early development. Findings are signals for human review, not proof of exploitability or a substitute for a professional security audit.

## Features

- Scan individual Python files or entire directories.
- Detect potentially dangerous Python patterns.
- Identify dynamic code execution through `eval()` and `exec()`.
- Detect bare `except` clauses.
- Identify hard-coded credential-like strings.
- Detect potentially unsafe SQL construction.
- Identify unsafe pickle deserialization.
- Detect MD5 and SHA1 usage.
- Generate text, JSON, and Markdown reports.
- Filter findings by severity.
- Generate AI-powered security explanations using Google Gemini.
- Generate AI-proposed secure replacement code.
- Limit AI processing to five findings per request.
- Run automated tests through GitHub Actions.

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Xhkbasharat/RepoGuardian-AI.git

cd RepoGuardian-AI

python -m venv .venv

# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install -e ".[dev]"
```

## Basic usage

Scan the current directory:

```bash
repoguardian .
```

Scan a specific Python file:

```bash
repoguardian example.py
```

Scan a directory:

```bash
repoguardian ./src
```

## Report formats

Generate JSON:

```bash
repoguardian . --format json
```

Generate Markdown:

```bash
repoguardian . --format markdown
```

Save a report:

```bash
repoguardian . --format markdown --output report.md
```

## Severity filtering

Show only high-severity findings:

```bash
repoguardian . --severity HIGH
```

Other supported levels:

```bash
repoguardian . --severity MEDIUM

repoguardian . --severity LOW
```

## AI-powered security explanations

RepoGuardian can use Google Gemini to explain detected vulnerabilities.

### 1. Configure your API key

Obtain a Gemini API key from Google AI Studio.

Set it as an environment variable.

macOS / Linux:

```bash
export GEMINI_API_KEY="your-api-key"
```

Windows PowerShell:

```powershell
$env:GEMINI_API_KEY="your-api-key"
```

Never hard-code API keys in source files or commit them to GitHub.

### 2. Generate explanations

```bash
repoguardian . --explain-ai
```

Gemini provides additional context about the vulnerability, its potential impact, and recommended remediation.

## AI-powered secure fix suggestions

RepoGuardian can also ask Gemini to propose replacement code for detected issues.

Run:

```bash
repoguardian . --fix-ai
```

The AI Fix Engine provides:

1. Problem description.
2. Proposed security improvement.
3. Replacement Python code.
4. Additional dependency information.
5. Verification instructions.

Example:

```bash
repoguardian example.py --fix-ai
```

The AI Fix Engine currently processes up to five findings per request.

**Important:** Fix suggestions are proposals, not automatically applied patches. Review generated code, test it, and verify that it preserves the intended application behavior before using it.

## Gemini model configuration

You can optionally select a Gemini model using:

```bash
export GEMINI_MODEL="your-supported-model"
```

If not specified, RepoGuardian uses its configured default model.

## Security and privacy

RepoGuardian is designed to perform static analysis without executing the target Python code.

However, optional AI features send prompts and relevant source context to Google's Gemini API.

Important considerations:

- Source context for hard-coded-secret findings (`RG-SEC001`) is withheld.
- Other source context receives limited pattern-based redaction.
- Redaction is not guaranteed to detect every secret.
- Do not send confidential or proprietary source code to an external AI service unless you are authorized to do so.
- Never include real API keys, passwords, or credentials in test files or public issues.
- AI-generated replacement code must be reviewed and tested.

RepoGuardian does not automatically modify source files.

## Development and testing

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run lint checks:

```bash
ruff check .
```

Run tests:

```bash
pytest -q
```

## Current project status

- [x] Python static-analysis scanner
- [x] Security detection rules
- [x] Text, JSON, and Markdown reports
- [x] Severity filtering
- [x] Google Gemini integration
- [x] AI security explanations
- [x] AI-proposed secure fixes
- [x] Automated tests
- [x] GitHub Actions CI

## Roadmap

- [ ] Configurable rule packs
- [ ] SARIF output for GitHub Code Scanning
- [ ] Pull request review workflow
- [ ] Safer, reviewable patch generation
- [ ] Additional programming language support

## Contributing

Contributions, bug reports, and feature requests are welcome.

Start with [CONTRIBUTING.md](CONTRIBUTING.md).

Please include tests for new detection rules and never submit real secrets or private source code in an issue.

## License

MIT License. See [LICENSE](LICENSE).