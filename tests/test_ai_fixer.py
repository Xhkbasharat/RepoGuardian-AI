import pytest

from repoguardian import ai_fixer
from repoguardian.ai_explainer import GeminiExplainerError
from repoguardian.models import Finding


def make_finding(path, rule_id="RG-PY001"):
    return Finding(
        rule_id=rule_id,
        severity="HIGH",
        message="Dynamic code execution detected",
        path=str(path),
        line=2,
        recommendation="Avoid eval/exec; use safe alternatives.",
    )


def test_suggest_fix_uses_gemini_response(tmp_path, monkeypatch):
    source = tmp_path / "example.py"
    source.write_text(
        'user_input = input("Expression: ")\n'
        "result = eval(user_input)\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")

    def fake_generate_response(prompt, api_key, model):
        assert "RG-PY001" in prompt
        assert "Replacement code" in prompt
        assert api_key == "test-api-key"
        assert model == ai_fixer.DEFAULT_MODEL
        return "Proposed fix: use a restricted mathematical parser."

    monkeypatch.setattr(
        ai_fixer,
        "_generate_response",
        fake_generate_response,
    )

    result = ai_fixer.suggest_fix(make_finding(source))

    assert "restricted mathematical parser" in result


def test_suggest_fix_requires_api_key(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    finding = make_finding(tmp_path / "example.py")

    with pytest.raises(GeminiExplainerError, match="API key not found"):
        ai_fixer.suggest_fix(finding)


def test_secret_finding_withholds_source_context(tmp_path, monkeypatch):
    source = tmp_path / "secrets.py"
    source.write_text(
        'api_key = "example-secret-value"\n',
        encoding="utf-8",
    )

    captured = {}

    def fake_generate_response(prompt, api_key, model):
        captured["prompt"] = prompt
        return "Review the secret handling and rotate the exposed credential."

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(
        ai_fixer,
        "_generate_response",
        fake_generate_response,
    )

    finding = make_finding(source, rule_id="RG-SEC001")
    ai_fixer.suggest_fix(finding)

    assert "Source context withheld" in captured["prompt"]
    assert "example-secret-value" not in captured["prompt"]
