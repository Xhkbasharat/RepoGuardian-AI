
import pytest

from repoguardian import ai_explainer
from repoguardian.ai_explainer import (
    GeminiExplainerError,
    explain_finding,
)
from repoguardian.models import Finding


def make_finding(path, rule_id="RG-PY001"):
    return Finding(
        rule_id=rule_id,
        severity="HIGH",
        message="Use of eval() can execute arbitrary code.",
        path=str(path),
        line=2,
        recommendation="Avoid eval() and use safer alternatives.",
    )


def test_explain_finding_uses_gemini_response(
    tmp_path,
    monkeypatch,
):
    source = tmp_path / "example.py"
    source.write_text(
        'user_input = "hello"\nresult = eval(user_input)\n',
        encoding="utf-8",
    )

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")

    def fake_generate_response(prompt, api_key, model):
        assert "RG-PY001" in prompt
        assert api_key == "test-api-key"
        assert model == ai_explainer.DEFAULT_MODEL
        return "This finding identifies unsafe dynamic code execution."

    monkeypatch.setattr(
        ai_explainer,
        "_generate_response",
        fake_generate_response,
    )

    result = explain_finding(make_finding(source))

    assert "unsafe dynamic code execution" in result


def test_explain_finding_requires_api_key(
    tmp_path,
    monkeypatch,
):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    finding = make_finding(tmp_path / "example.py")

    with pytest.raises(GeminiExplainerError, match="API key not found"):
        explain_finding(finding)


def test_secret_finding_withholds_source_context(
    tmp_path,
    monkeypatch,
):
    source = tmp_path / "secrets.py"
    source.write_text(
        'api_key = "example-secret-value"\n',
        encoding="utf-8",
    )

    finding = make_finding(source, rule_id="RG-SEC001")

    captured = {}

    def fake_generate_response(prompt, api_key, model):
        captured["prompt"] = prompt
        return "The finding may expose a hardcoded secret."

    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")

    monkeypatch.setattr(
        ai_explainer,
        "_generate_response",
        fake_generate_response,
    )

    explain_finding(finding)

    assert "Source context withheld" in captured["prompt"]
    assert "example-secret-value" not in captured["prompt"]
