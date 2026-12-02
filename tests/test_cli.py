
import hashlib
from pathlib import Path

import pytest

from repoguardian import cli
from repoguardian.cli import main
from repoguardian.models import PatchProposal


def create_sample_project(tmp_path: Path):
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import hashlib\n"
        "value = eval(user_input)\n"
        "hashlib.md5(data)\n"
        "try:\n"
        "    work()\n"
        "except:\n"
        "    pass\n",
        encoding="utf-8",
    )
    return sample


def make_proposal(source: Path) -> PatchProposal:
    original = source.read_text(encoding="utf-8")
    proposed = original.replace(
        "eval(user_input)",
        "str(user_input)",
    )

    return PatchProposal(
        path=str(source),
        original_hash=hashlib.sha256(
            original.encode("utf-8")
        ).hexdigest(),
        original_text=original,
        proposed_text=proposed,
        diff="Test patch preview",
    )


def test_high_severity_filter(tmp_path: Path, capsys):
    sample = create_sample_project(tmp_path)
    result = main([str(sample), "--severity", "HIGH"])
    output = capsys.readouterr().out

    assert result == 0
    assert "RG-PY001" in output
    assert "RG-SEC004" not in output
    assert "RG-PY005" not in output


def test_medium_severity_filter(tmp_path: Path, capsys):
    sample = create_sample_project(tmp_path)
    result = main([str(sample), "--severity", "MEDIUM"])
    output = capsys.readouterr().out

    assert result == 0
    assert "RG-SEC004" in output
    assert "RG-PY001" not in output
    assert "RG-PY005" not in output


def test_low_severity_filter(tmp_path: Path, capsys):
    sample = create_sample_project(tmp_path)
    result = main([str(sample), "--severity", "LOW"])
    output = capsys.readouterr().out

    assert result == 0
    assert "RG-PY005" in output
    assert "RG-PY001" not in output
    assert "RG-SEC004" not in output


def test_apply_patch_with_exact_approval(
    tmp_path: Path,
    monkeypatch,
    capsys,
):
    sample = create_sample_project(tmp_path)
    original = sample.read_text(encoding="utf-8")
    proposal = make_proposal(sample)

    monkeypatch.setattr(
        cli,
        "build_patch_proposal",
        lambda finding: proposal,
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "APPLY",
    )

    result = main([
        str(sample),
        "--severity",
        "HIGH",
        "--apply-patch-ai",
    ])

    output = capsys.readouterr().out

    assert result == 0
    assert "Patch applied successfully" in output
    assert sample.read_text(encoding="utf-8") == proposal.proposed_text

    backup = tmp_path / "sample.py.repoguardian.bak"
    assert backup.exists()
    assert backup.read_text(encoding="utf-8") == original


def test_cancelled_patch_does_not_modify_source(
    tmp_path: Path,
    monkeypatch,
    capsys,
):
    sample = create_sample_project(tmp_path)
    original = sample.read_text(encoding="utf-8")
    proposal = make_proposal(sample)

    monkeypatch.setattr(
        cli,
        "build_patch_proposal",
        lambda finding: proposal,
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: "NO",
    )

    result = main([
        str(sample),
        "--severity",
        "HIGH",
        "--apply-patch-ai",
    ])

    output = capsys.readouterr().out

    assert result == 0
    assert "Patch cancelled" in output
    assert sample.read_text(encoding="utf-8") == original
    assert not (
        tmp_path / "sample.py.repoguardian.bak"
    ).exists()


def test_apply_patch_rejects_multiple_findings(
    tmp_path: Path,
    monkeypatch,
    capsys,
):
    sample = create_sample_project(tmp_path)

    def unexpected_proposal(finding):
        pytest.fail("Patch generation should not run for multiple findings")

    monkeypatch.setattr(
        cli,
        "build_patch_proposal",
        unexpected_proposal,
    )

    result = main([
        str(sample),
        "--apply-patch-ai",
    ])

    captured = capsys.readouterr()

    assert result == 2
    assert "requires exactly one finding" in captured.err


def test_apply_patch_handles_end_of_input(
    tmp_path: Path,
    monkeypatch,
    capsys,
):
    sample = create_sample_project(tmp_path)
    original = sample.read_text(encoding="utf-8")
    proposal = make_proposal(sample)

    monkeypatch.setattr(
        cli,
        "build_patch_proposal",
        lambda finding: proposal,
    )

    def raise_eof(prompt):
        raise EOFError

    monkeypatch.setattr(
        "builtins.input",
        raise_eof,
    )

    result = main([
        str(sample),
        "--severity",
        "HIGH",
        "--apply-patch-ai",
    ])

    output = capsys.readouterr().out

    assert result == 2
    assert "Source file was not modified" in output
    assert sample.read_text(encoding="utf-8") == original
    assert not (
        tmp_path / "sample.py.repoguardian.bak"
    ).exists()
