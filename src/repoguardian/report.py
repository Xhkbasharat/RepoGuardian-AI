import json

def render_json(files_scanned, findings):
    return json.dumps({
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings]
    }, indent=2)

def render_markdown(files_scanned, findings):
    lines = [
        "# RepoGuardian AI Report",
        f"Files scanned: {files_scanned}",
        f"Findings: {len(findings)}",
        ""
    ]

    for f in findings:
        lines.extend([
            f"## {f.rule_id} - {f.severity}",
            f"Location: {f.path}:{f.line}",
            f.message,
            f"Recommendation: {f.recommendation}",
            ""
        ])

    return "\n".join(lines)
