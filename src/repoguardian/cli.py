
import argparse
import sys
from pathlib import Path

from .ai_explainer import GeminiExplainerError, explain_finding
from .ai_fixer import suggest_fix
from .patch_applier import PatchApplierError, apply_patch
from .patch_generator import (
    PatchGeneratorError,
    build_patch_proposal,
    generate_patch,
)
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

    parser.add_argument(
        "--explain-ai",
        action="store_true",
        help="Use Google Gemini to explain up to five findings",
    )

    parser.add_argument(
        "--fix-ai",
        action="store_true",
        help="Use Google Gemini to propose secure fixes for up to five findings",
    )

    parser.add_argument(
        "--patch-ai",
        action="store_true",
        help="Generate validated AI patch previews for up to five findings",
    )

    parser.add_argument(
        "--apply-patch-ai",
        action="store_true",
        help=(
            "Generate and interactively apply one AI patch "
            "after exact APPLY approval"
        ),
    )

    args = parser.parse_args(argv)

    try:
        ai_options = [
            args.explain_ai,
            args.fix_ai,
            args.patch_ai,
            args.apply_patch_ai,
        ]

        if sum(ai_options) > 1:
            parser.error(
                "Use only one of --explain-ai, --fix-ai, "
                "--patch-ai, or --apply-patch-ai"
            )

        if any(ai_options) and args.format != "text":
            parser.error(
                "AI options require --format text"
            )

        if args.apply_patch_ai and args.output:
            parser.error(
                "--apply-patch-ai cannot be used with --output; "
                "the patch preview must be displayed in the terminal"
            )

        files_scanned, findings = scan(args.target)

        if args.severity:
            findings = [
                finding
                for finding in findings
                if finding.severity == args.severity
            ]

        if args.apply_patch_ai:
            if not findings:
                print("No findings detected. No patch is needed.")
                return 0

            if len(findings) != 1:
                print(
                    f"Found {len(findings)} findings. "
                    "--apply-patch-ai requires exactly one finding. "
                    "Narrow the scan or use --severity to filter findings.",
                    file=sys.stderr,
                )
                return 2

            finding = findings[0]
            proposal = build_patch_proposal(finding)

            print("AI-GENERATED PATCH PREVIEW")
            print(f"Finding: {finding.rule_id}")
            print(f"File: {finding.path}:{finding.line}")
            print(proposal.preview())
            print()
            print(
                "WARNING: Review the proposed change carefully. "
                "Syntax validation does not prove behavioral equivalence."
            )

            try:
                approval = input(
                    "\nType APPLY exactly to apply this patch: "
                )
            except EOFError:
                print(
                    "\nNo approval received. Source file was not modified."
                )
                return 2

            if approval != "APPLY":
                print("Approval not received. Patch cancelled.")
                return 0

            backup = apply_patch(
                proposal,
                approval=approval,
            )

            print("\nPatch applied successfully.")
            print(f"Backup created: {backup}")
            print(
                "Review and test the modified source file. "
                "The backup has been preserved."
            )
            return 0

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

            if args.explain_ai and findings:
                lines.extend(
                    [
                        "AI SECURITY EXPLANATIONS",
                        "Explanations are generated by Google Gemini.",
                        "",
                    ]
                )

                for finding in findings[:5]:
                    explanation = explain_finding(finding)
                    lines.extend(
                        [
                            (
                                f"Explaining {finding.rule_id} "
                                f"({finding.path}:{finding.line})..."
                            ),
                            explanation,
                            "",
                        ]
                    )

                if len(findings) > 5:
                    lines.append(
                        f"AI explanations limited to 5 findings. "
                        f"{len(findings) - 5} finding(s) were not explained."
                    )

            if args.fix_ai:
                if findings:
                    lines.extend(
                        [
                            "AI-PROPOSED SECURE FIXES",
                            "Generated by Google Gemini.",
                            "These are proposals only; source files are not modified.",
                            "",
                        ]
                    )

                    for finding in findings[:5]:
                        proposal = suggest_fix(finding)
                        lines.extend(
                            [
                                (
                                    f"Proposed fix for {finding.rule_id} "
                                    f"({finding.path}:{finding.line})"
                                ),
                                proposal,
                                "",
                            ]
                        )

                    if len(findings) > 5:
                        lines.append(
                            f"AI fixes limited to 5 findings. "
                            f"{len(findings) - 5} finding(s) were not processed."
                        )
                else:
                    lines.append("No findings detected. No AI fixes are needed.")

            if args.patch_ai:
                if findings:
                    lines.extend(
                        [
                            "AI-GENERATED PATCH PREVIEWS",
                            "Generated by Google Gemini.",
                            "These are previews only; source files are not modified.",
                            "Review every proposed change before applying it manually.",
                            "",
                        ]
                    )

                    for finding in findings[:5]:
                        patch = generate_patch(finding)
                        lines.extend(
                            [
                                (
                                    f"Patch for {finding.rule_id} "
                                    f"({finding.path}:{finding.line})"
                                ),
                                patch,
                                "",
                            ]
                        )

                    if len(findings) > 5:
                        lines.append(
                            f"AI patches limited to 5 findings. "
                            f"{len(findings) - 5} finding(s) were not processed."
                        )
                else:
                    lines.append("No findings detected. No patches are needed.")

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

    except (
        OSError,
        GeminiExplainerError,
        PatchGeneratorError,
        PatchApplierError,
    ) as error:
        print(f"RepoGuardian error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
