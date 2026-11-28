
from pathlib import Path

from repoguardian.scanner import scan


def test_detects_eval_and_bare_except(tmp_path: Path):
    sample = tmp_path / "sample.py"
    sample.write_text(
        "value = eval(user_input)\n"
        "try:\n"
        "    work()\n"
        "except:\n"
        "    pass\n",
        encoding="utf-8",
    )

    count, findings = scan(tmp_path)

    rule_ids = {finding.rule_id for finding in findings}
    assert count == 1
    assert "RG-PY001" in rule_ids
    assert "RG-PY005" in rule_ids


def test_ignores_non_python_files(tmp_path: Path):
    sample = tmp_path / "notes.txt"
    sample.write_text("eval(user_input)", encoding="utf-8")

    count, findings = scan(tmp_path)

    assert count == 0
    assert findings == []


def test_detects_hardcoded_api_key(tmp_path: Path):
    sample = tmp_path / "secrets.py"
    sample.write_text(
        'API_KEY = "sk_test_123456789abcdef"\n',
        encoding="utf-8",
    )

    count, findings = scan(tmp_path)

    assert count == 1
    assert any(f.rule_id == "RG-SEC001" for f in findings)


def test_ignores_secret_placeholders(tmp_path: Path):
    sample = tmp_path / "config.py"
    sample.write_text(
        'API_KEY = "YOUR_API_KEY"\n',
        encoding="utf-8",
    )

    count, findings = scan(tmp_path)

    assert count == 1
    assert not any(f.rule_id == "RG-SEC001" for f in findings)


def test_detects_unsafe_pickle(tmp_path: Path):
    sample = tmp_path / "unsafe.py"
    sample.write_text(
        "import pickle\n"
        "data = pickle.loads(user_data)\n",
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC003" for f in findings)


def test_detects_weak_hashing(tmp_path: Path):
    sample = tmp_path / "weak.py"
    sample.write_text(
        "import hashlib\n"
        "hashlib.md5(data)\n",
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC004" for f in findings)


def test_detects_sql_string_formatting(tmp_path: Path):
    sample = tmp_path / "sql.py"
    sample.write_text(
        'query = "SELECT * FROM users WHERE id = %s" % user_id\n',
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC002" for f in findings)


def test_detects_sql_format_method(tmp_path: Path):
    sample = tmp_path / "sql_format.py"
    sample.write_text(
        'query = "SELECT * FROM users WHERE id = {}".format(user_id)\n',
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC002" for f in findings)


def test_detects_pickle_load(tmp_path: Path):
    sample = tmp_path / "pickle_load.py"
    sample.write_text(
        "import pickle\n"
        "data = pickle.load(file_object)\n",
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC003" for f in findings)


def test_detects_sha1_hashing(tmp_path: Path):
    sample = tmp_path / "sha1.py"
    sample.write_text(
        "import hashlib\n"
        "hashlib.sha1(data)\n",
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC004" for f in findings)
def test_detects_sql_f_string(tmp_path: Path):
    sample = tmp_path / "sql_fstring.py"
    sample.write_text(
        'query = f"SELECT * FROM users WHERE id = {user_id}"\n',
        encoding="utf-8",
    )

    _, findings = scan(tmp_path)

    assert any(f.rule_id == "RG-SEC002" for f in findings)