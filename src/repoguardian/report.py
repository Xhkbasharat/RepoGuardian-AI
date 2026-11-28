import json


def render_json(files_scanned, findings):
    return json.dumps(
        {
            "files_scanned": files_scanned,
            "findings": [finding.to_dict() for finding in findings],
        },
        indent=2,
    )


def render_markdown(files_scanned, findings):
    lines = [
        "# RepoGuardian AI Scan Report",
        "",
        f"Files scanned: {files_scanned}",
        f"Findings: {len(findings)}",
        "",
    ]

    for finding in findings:
        lines.extend(
            [
                f"## {finding.rule_id} — {finding.severity}",
                f"- **File:** {finding.path}:{finding.line}",
                f"- **Issue:** {finding.message}",
                f"- **Recommendation:** {finding.recommendation}",
                "",
            ]
        )

    return "\n".join(lines)
