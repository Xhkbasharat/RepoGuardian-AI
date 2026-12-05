# 🛡️ RepoGuardian-AI

### AI-Powered Python Security Scanner & Intelligent Code Analysis

<p align="center">
  <strong>Detect vulnerabilities. Understand risks. Generate safer code.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/AI-Google%20Gemini-8E75B2?logo=googlegemini&logoColor=white" alt="Google Gemini">
  <img src="https://img.shields.io/badge/Tests-57%20passing-success" alt="Tests">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
  <img src="https://img.shields.io/badge/Status-v0.3-orange" alt="Version 0.3">
</p>

---

## 🚀 Overview

**RepoGuardian-AI** is an AI-powered Python security analysis tool designed to identify potentially dangerous code patterns, detect security vulnerabilities, and help developers write safer Python applications.

It combines traditional static code analysis with Google's Gemini AI to provide vulnerability explanations, intelligent fix suggestions, and structured patch previews.

Unlike tools that only report suspicious code, RepoGuardian-AI aims to help developers understand security risks and explore practical remediation strategies.

### Why RepoGuardian-AI?

- Identify potentially vulnerable Python code.
- Understand why a coding pattern may be dangerous.
- Receive AI-assisted security explanations.
- Generate suggested code improvements.
- Preview proposed patches before applying them.
- Apply approved patches through a controlled workflow.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| Static Analysis | Analyzes Python source code without executing the target program |
| Security Detection | Identifies multiple potentially dangerous coding patterns |
| Secret Detection | Finds credential-like strings and JWT-like tokens |
| AI Explanations | Uses Gemini to explain detected vulnerabilities |
| AI Fix Suggestions | Generates suggested secure replacement code |
| Patch Preview | Creates structured AI-generated patch proposals |
| Controlled Patch Application | Requires explicit approval before applying a proposed patch |
| Security Reports | Supports text, JSON, and Markdown reporting |
| Severity Filtering | Filters findings by severity |
| Automated Testing | Uses Pytest and GitHub Actions |

---

## 🔍 Security Detection Rules

RepoGuardian-AI includes the following security detection rules:

| Rule ID | Detection | Severity |
|---|---|---|
| RG-SEC001 | Hardcoded secrets and credentials | HIGH |
| RG-SEC002 | Potential SQL injection | HIGH |
| RG-SEC003 | Unsafe pickle deserialization | HIGH |
| RG-SEC004 | Weak hashing algorithms (MD5/SHA1) | MEDIUM |
| RG-SEC005 | Potential command injection | HIGH |
| RG-SEC006 | Potential path traversal | HIGH |
| RG-SEC007 | Unsafe YAML deserialization | HIGH |
| RG-SEC008 | Insecure TLS/SSL configuration | HIGH |
| RG-SEC009 | JWT-like hardcoded tokens | HIGH |

Additional Python code-quality checks include:

- Dynamic code execution through `eval()` and `exec()`.
- Bare exception handling.

**Note:** These are static-analysis heuristics. A finding indicates a potentially risky pattern, not necessarily an exploitable vulnerability.

---

## 🧠 Gemini AI Integration

RepoGuardian-AI integrates Google's Gemini API to provide additional security analysis.

### AI Security Explanations

```bash
repoguardian . --explain-ai
```

Gemini can help explain:

- What the detected issue means.
- Why the coding pattern may be dangerous.
- Potential security impact.
- Recommended remediation.

### AI-Powered Fix Suggestions

```bash
repoguardian . --fix-ai
```

The AI Fix Engine can provide:

1. Problem description.
2. Suggested security improvement.
3. Replacement Python code.
4. Dependency considerations.
5. Verification instructions.

### AI Patch Preview

```bash
repoguardian . --patch-ai
```

Generates a structured patch proposal for review before applying changes.

### Controlled Patch Application

```bash
repoguardian . --apply-patch-ai
```

The controlled patch workflow includes:

- Source-file integrity verification.
- Patch validation.
- Python syntax checking.
- Explicit user approval.
- Backup creation.
- Atomic file replacement.
- Best-effort rollback on failure.

**Important:** Review all proposed changes and test the resulting application. Syntax validation does not guarantee semantic correctness or preserve every application behavior.

---

## ⚙️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| AST | Static code analysis |
| Regular Expressions | Pattern-based detection |
| Google Gemini API | AI security explanations and fix suggestions |
| Pytest | Automated testing |
| Ruff | Code quality and linting |
| Git & GitHub | Version control and collaboration |
| GitHub Actions | Continuous integration |

---

## 📦 Installation

### Requirements

- Python 3.10 or newer
- Git
- Internet connection for installation and optional Gemini AI features

### 1. Clone the repository

```bash
git clone https://github.com/Xhkbasharat/RepoGuardian-AI.git
```

### 2. Enter the project directory

```bash
cd RepoGuardian-AI
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the environment

**Linux / macOS**

```bash
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
python -m pip install -e ".[dev]"
```

---

## 🛠️ Usage Guide

### Scan the current directory

```bash
repoguardian .
```

### Scan a Python file

```bash
repoguardian example.py
```

### Scan a specific directory

```bash
repoguardian ./src
```

### Generate a JSON report

```bash
repoguardian . --format json
```

### Generate a Markdown report

```bash
repoguardian . --format markdown
```

### Save a report

```bash
repoguardian . --format markdown --output report.md
```

### Filter high-severity findings

```bash
repoguardian . --severity HIGH
```

Other supported severity levels:

```bash
repoguardian . --severity MEDIUM
repoguardian . --severity LOW
```

---

## 🔑 Gemini API Configuration

AI-powered features require a Google Gemini API key.

### 1. Obtain an API key

Get your API key from:

https://aistudio.google.com/apikey

### 2. Configure the environment variable

**Linux / macOS**

```bash
export GEMINI_API_KEY="your-api-key"
```

**Windows PowerShell**

```powershell
$env:GEMINI_API_KEY="your-api-key"
```

### 3. Optional model configuration

```bash
export GEMINI_MODEL="your-supported-model"
```

RepoGuardian-AI uses its configured default model when no override is supplied.

**Security warning:** Never hardcode API keys or commit credentials to GitHub.

---

## 🏗️ Project Architecture

```text
RepoGuardian-AI/
│
├── src/
│   └── repoguardian/
│       ├── __init__.py
│       ├── cli.py
│       ├── models.py
│       ├── rules.py
│       ├── scanner.py
│       ├── report.py
│       ├── ai_explainer.py
│       ├── ai_fixer.py
│       ├── patch_generator.py
│       └── patch_applier.py
│
├── tests/
│   ├── test_scanner.py
│   ├── test_cli.py
│   ├── test_ai_explainer.py
│   ├── test_ai_fixer.py
│   ├── test_patch_generator.py
│   └── test_patch_applier.py
│
├── .github/
│   └── workflows/
│       └── ci.yml
│
├── README.md
├── pyproject.toml
└── LICENSE
```

### Core Components

- **Scanner:** Coordinates source-code scanning.
- **Rules:** Contains vulnerability and code-quality detection logic.
- **Models:** Defines structured finding and patch data.
- **Report:** Generates scan reports.
- **AI Explainer:** Provides Gemini-powered explanations.
- **AI Fixer:** Generates suggested code fixes.
- **Patch Generator:** Creates and validates structured patch proposals.
- **Patch Applier:** Applies approved patches with integrity checks and backups.
- **CLI:** Provides the command-line interface.

---

## 🧪 Testing and Code Quality

RepoGuardian-AI includes an automated test suite.

Run all tests:

```bash
pytest -q
```

Run Ruff:

```bash
ruff check .
```

Check Git whitespace errors:

```bash
git diff --check
```

### Current Validation Results

| Validation | Result |
|---|---|
| Automated tests | 57 passed |
| Ruff | All checks passed |
| Git diff check | Passed |
| GitHub push | Successful |

These results reflect the v0.3 development milestone.

---

## 🔐 Security and Privacy

RepoGuardian-AI is designed to analyze Python source code without executing the target program during static scanning.

However, optional AI functionality sends prompts and relevant source context to Google's Gemini API.

Important considerations:

- Source context for RG-SEC001 findings is withheld.
- Other source context receives limited pattern-based redaction.
- Redaction cannot guarantee detection of every secret.
- Do not submit confidential or proprietary source code to an external AI service unless authorized.
- AI-generated code must be reviewed and tested.
- Static analysis cannot guarantee that every vulnerability will be detected.

Controlled patch application includes safety checks, but it is not a substitute for source control, backups, code review, and application testing.

---

## 🗺️ Roadmap

Future development opportunities include:

- [ ] Additional security detection rules.
- [ ] Improved import-alias and data-flow analysis.
- [ ] Configurable security rule packs.
- [ ] SARIF report support.
- [ ] GitHub Code Scanning integration.
- [ ] Pull request security review.
- [ ] Improved false-positive reduction.
- [ ] Expanded test coverage.
- [ ] Additional programming language support.

---

## 🤝 Contributing

Contributions, suggestions, bug reports, and feature requests are welcome.

If you want to contribute:

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Add appropriate tests.
5. Run the test suite and Ruff.
6. Submit a pull request.

Please never include real credentials, private API keys, or confidential source code in public issues or test files.

---

## 📄 License

This project is distributed under the MIT License.

See the [LICENSE](LICENSE) file for details.

---

## 👨‍💻 Project

**RepoGuardian-AI**

Developed by **Xhkbasharat**

GitHub Repository:

https://github.com/Xhkbasharat/RepoGuardian-AI

---

<p align="center">
  <strong>Secure Code. Smarter Analysis. Safer Development.</strong>
</p>

<p align="center">
  ⭐ If you find RepoGuardian-AI useful, consider starring the repository!
</p>
