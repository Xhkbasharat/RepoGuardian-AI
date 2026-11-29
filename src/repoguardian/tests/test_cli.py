
from pathlib import Path

from repoguardian.cli import main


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
