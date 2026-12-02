import hashlib

import pytest

from repoguardian import patch_generator
from repoguardian.ai_explainer import GeminiExplainerError
from repoguardian.models import Finding


def make_finding(path, rule_id="RG-PY001", line=2):
    return Finding(
        rule_id=rule_id,
        severity="HIGH",
        message="Dynamic code execution detected",
        path=str(path),
        line=line,
        recommendation="Avoid eval/exec; use safe alternatives.",
    )


def valid_response(code="result = ast.literal_eval(user_input)"):
    return (
        "REPLACEMENT:\n"
        "```python\n"
        f"{code}\n"
        "```\n"
        "EXPLANATION:\n"
        "Proposed replacement.\n"
    )


def test_generate_patch_returns_diff_without_modifying_file(
    tmp_path, monkeypatch
):
    source = tmp_path / "example.py"
    original = (
        "import ast\n"
        'user_input = input("Expression: ")\n'
        "result = eval(user_input)\n"
    )
    source.write_text(original, encoding="utf-8")

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(
        patch_generator,
        "_generate_response",
        lambda **kwargs: valid_response(),
    )

    result = patch_generator.generate_patch(
        make_finding(source, line=3)
    )

    assert "--- a/example.py" in result
    assert "+++ b/example.py" in result
    assert "-result = eval(user_input)" in result
    assert "+result = ast.literal_eval(user_input)" in result
    assert "Static name-resolution check passed." in result
    assert "Behavioral equivalence has not been verified." in result
    assert source.read_text(encoding="utf-8") == original


def test_build_patch_proposal_returns_structured_data(
    tmp_path, monkeypatch
):
    source = tmp_path / "example.py"
    original = (
        "import ast\n"
        'user_input = input("Expression: ")\n'
        "result = eval(user_input)\n"
    )
    source.write_text(original, encoding="utf-8")

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(
        patch_generator,
        "_generate_response",
        lambda **kwargs: valid_response(),
    )

    proposal = patch_generator.build_patch_proposal(
        make_finding(source, line=3)
    )

    assert proposal.path == str(source)
    assert proposal.original_hash == hashlib.sha256(
        original.encode("utf-8")
    ).hexdigest()
    assert proposal.original_text == original
    assert "result = ast.literal_eval(user_input)" in proposal.proposed_text
    assert "-result = eval(user_input)" in proposal.diff
    assert "+result = ast.literal_eval(user_input)" in proposal.diff
    assert "Behavioral equivalence has not been verified." in (
        proposal.preview()
    )
    assert source.read_text(encoding="utf-8") == original


def test_generate_patch_rejects_missing_import(
    tmp_path, monkeypatch
):
    source = tmp_path / "example.py"
    original = (
        'user_input = input("Expression: ")\n'
        "result = eval(user_input)\n"
    )
    source.write_text(original, encoding="utf-8")

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(
        patch_generator,
        "_generate_response",
        lambda **kwargs: valid_response(),
    )

    with pytest.raises(
        patch_generator.PatchGeneratorError,
        match="undefined name.*ast",
    ):
        patch_generator.generate_patch(make_finding(source))

    assert source.read_text(encoding="utf-8") == original


def test_generate_patch_rejects_secret_findings(tmp_path, monkeypatch):
    source = tmp_path / "secrets.py"
    source.write_text(
        'api_key = "example-secret-value"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")

    with pytest.raises(
        patch_generator.PatchGeneratorError,
        match="disabled for secret findings",
    ):
        patch_generator.generate_patch(
            make_finding(source, rule_id="RG-SEC001")
        )


def test_generate_patch_requires_api_key(tmp_path, monkeypatch):
    source = tmp_path / "example.py"
    source.write_text(
        "first = 1\nresult = eval(input())\n",
        encoding="utf-8",
    )

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    with pytest.raises(
        GeminiExplainerError,
        match="API key not found",
    ):
        patch_generator.generate_patch(make_finding(source))


def test_generate_patch_rejects_invalid_response(tmp_path, monkeypatch):
    source = tmp_path / "example.py"
    source.write_text(
        "first = 1\nresult = eval(input())\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(
        patch_generator,
        "_generate_response",
        lambda **kwargs: "Invalid response",
    )

    with pytest.raises(
        patch_generator.PatchGeneratorError,
        match="missing required sections",
    ):
        patch_generator.generate_patch(make_finding(source))


def test_generate_patch_rejects_invalid_finding_line(
    tmp_path, monkeypatch
):
    source = tmp_path / "example.py"
    source.write_text("first = 1\n", encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")

    with pytest.raises(
        patch_generator.PatchGeneratorError,
        match="Finding line does not exist",
    ):
        patch_generator.generate_patch(
            make_finding(source, line=10)
        )


def test_generate_patch_rejects_invalid_python_syntax(
    tmp_path, monkeypatch
):
    source = tmp_path / "example.py"
    source.write_text(
        "first = 1\nresult = eval(input())\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(
        patch_generator,
        "_generate_response",
        lambda **kwargs: valid_response(
            "if True print('invalid')"
        ),
    )

    with pytest.raises(
        patch_generator.PatchGeneratorError,
        match="invalid Python syntax",
    ):
        patch_generator.generate_patch(make_finding(source))


def test_generate_patch_detects_source_change(tmp_path, monkeypatch):
    source = tmp_path / "example.py"
    original = "first = 1\nresult = eval(input())\n"
    source.write_text(original, encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")

    def change_source_during_generation(**kwargs):
        source.write_text(
            original + "changed = True\n",
            encoding="utf-8",
        )
        return valid_response()

    monkeypatch.setattr(
        patch_generator,
        "_generate_response",
        change_source_during_generation,
    )

    with pytest.raises(
        patch_generator.PatchGeneratorError,
        match="Source file changed",
    ):
        patch_generator.generate_patch(make_finding(source))