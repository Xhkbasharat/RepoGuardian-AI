
import hashlib
import stat

import pytest

from repoguardian import patch_applier
from repoguardian.models import PatchProposal
from repoguardian.patch_applier import (
    PatchApplierError,
    apply_patch,
)


def make_proposal(source, original, proposed):
    return PatchProposal(
        path=str(source),
        original_hash=hashlib.sha256(
            original.encode("utf-8")
        ).hexdigest(),
        original_text=original,
        proposed_text=proposed,
        diff="test diff",
    )


def test_rejects_without_exact_approval(tmp_path):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    source.write_text(original, encoding="utf-8")

    proposal = make_proposal(
        source,
        original,
        "result = int(input())\n",
    )

    with pytest.raises(
        PatchApplierError,
        match="approval",
    ):
        apply_patch(proposal, approval="yes")

    assert source.read_text(encoding="utf-8") == original


def test_applies_approved_patch_and_creates_backup(tmp_path):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    proposed = "result = int(input())\n"
    source.write_text(original, encoding="utf-8")

    proposal = make_proposal(source, original, proposed)

    backup = apply_patch(proposal, approval="APPLY")

    assert source.read_text(encoding="utf-8") == proposed
    assert backup.exists()
    assert backup.read_text(encoding="utf-8") == original
    assert backup != source


def test_rejects_stale_proposal(tmp_path):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    source.write_text(original, encoding="utf-8")

    proposal = make_proposal(
        source,
        original,
        "result = int(input())\n",
    )

    source.write_text(
        "result = input()\n",
        encoding="utf-8",
    )

    with pytest.raises(
        PatchApplierError,
        match="changed",
    ):
        apply_patch(proposal, approval="APPLY")

    assert source.read_text(encoding="utf-8") == "result = input()\n"


def test_rejects_invalid_python_without_modifying_source(tmp_path):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    source.write_text(original, encoding="utf-8")

    proposal = make_proposal(
        source,
        original,
        "if True print('invalid')\n",
    )

    with pytest.raises(
        PatchApplierError,
        match="syntax",
    ):
        apply_patch(proposal, approval="APPLY")

    assert source.read_text(encoding="utf-8") == original


def test_does_not_overwrite_existing_backup(tmp_path):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    proposed = "result = int(input())\n"
    source.write_text(original, encoding="utf-8")

    existing_backup = tmp_path / "example.py.repoguardian.bak"
    existing_backup.write_text(
        "keep this existing backup\n",
        encoding="utf-8",
    )

    proposal = make_proposal(source, original, proposed)

    backup = apply_patch(proposal, approval="APPLY")

    assert source.read_text(encoding="utf-8") == proposed
    assert existing_backup.read_text(encoding="utf-8") == (
        "keep this existing backup\n"
    )
    assert backup != existing_backup
    assert backup.read_text(encoding="utf-8") == original


def test_rejects_missing_source_file(tmp_path):
    source = tmp_path / "missing.py"
    original = "result = eval(input())\n"

    proposal = make_proposal(
        source,
        original,
        "result = int(input())\n",
    )

    with pytest.raises(PatchApplierError):
        apply_patch(proposal, approval="APPLY")


def test_rolls_back_when_post_write_validation_fails(
    tmp_path,
    monkeypatch,
):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    proposed = "result = int(input())\n"
    source.write_text(original, encoding="utf-8")

    proposal = make_proposal(source, original, proposed)

    real_parse = patch_applier.ast.parse
    parse_calls = 0

    def fail_on_second_parse(*args, **kwargs):
        nonlocal parse_calls
        parse_calls += 1

        if parse_calls == 2:
            raise SyntaxError("simulated validation failure")

        return real_parse(*args, **kwargs)

    monkeypatch.setattr(
        patch_applier.ast,
        "parse",
        fail_on_second_parse,
    )

    with pytest.raises(
        PatchApplierError,
        match="original file restored",
    ):
        apply_patch(proposal, approval="APPLY")

    assert source.read_text(encoding="utf-8") == original

    backup = tmp_path / "example.py.repoguardian.bak"
    assert backup.exists()
    assert backup.read_text(encoding="utf-8") == original


def test_preserves_source_file_permissions(tmp_path):
    source = tmp_path / "example.py"
    original = "result = eval(input())\n"
    proposed = "result = int(input())\n"
    source.write_text(original, encoding="utf-8")

    source.chmod(0o640)
    original_mode = stat.S_IMODE(source.stat().st_mode)

    proposal = make_proposal(source, original, proposed)

    apply_patch(proposal, approval="APPLY")

    applied_mode = stat.S_IMODE(source.stat().st_mode)

    assert source.read_text(encoding="utf-8") == proposed
    assert applied_mode == original_mode
