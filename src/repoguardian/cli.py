
import argparse
import sys
from pathlib import Path

from .report import render_json, render_markdown
from .scanner import scan


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="repoguardian",
        description="Scan Python projects for potential bugs and security issues.",
    )

    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File or directory to scan (default: current directory)",
    )

    parser.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Report format (default: text)",
    )

    parser.add_argument(
        "--severity",
        choices=["HIGH", "MEDIUM", "LOW"],
        help="Show only findings with the selected severity",
    )

    parser.add_argument(
        "--output",
        help="Optional file path for saving the report",
    )

    args = parser.parse_args(argv)

    try:
        files_scanned, findings = scan(args.target)

        # Filter findings by severity
        if args.severity:
            findings = [
                finding
                for finding in findings
                if finding.severity == args.severity
            ]

        # Generate report
        if args.format == "json":
            report = render_json(files_scanned, findings)

        elif args.format == "markdown":
            report = render_markdown(files_scanned, findings)

        else:
            lines = [
                "RepoGuardian AI Scan Report",
                f"Files scanned: {files_scanned}",
                f"Findings: {len(findings)}",
                "",
            ]

            for finding in findings:
                lines.extend(
                    [
                        f"[{finding.severity}] {finding.rule_id}",
                        f"  File: {finding.path}:{finding.line}",
                        f"  Issue: {finding.message}",
                        f"  Fix: {finding.recommendation}",
                        "",
                    ]
                )

            report = "\n".join(lines)

        if args.output:
            Path(args.output).write_text(
                report + "\n",
                encoding="utf-8",
            )
            print(f"Report saved to {args.output}")
        else:
            print(report)

        return 0

    except OSError as error:
        print(f"RepoGuardian error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
