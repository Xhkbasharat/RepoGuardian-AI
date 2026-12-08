
from repoguardian.scanner import scan


def test_detects_eval_and_bare_except(tmp_path):
    file_path = tmp_path / "unsafe.py"
    file_path.write_text(
        "eval('print(1)')\n"
        "try:\n"
        "    pass\n"
        "except:\n"
        "    pass\n"
    )

    _, findings = scan(file_path)

    rule_ids = {finding.rule_id for finding in findings}

    assert "RG-PY001" in rule_ids
    assert "RG-PY005" in rule_ids


def test_ignores_non_python_files(tmp_path):
    file_path = tmp_path / "example.txt"
    file_path.write_text("eval('print(1)')")

    file_count, findings = scan(file_path)

    assert file_count == 0
    assert findings == []


def test_detects_hardcoded_api_key(tmp_path):
    file_path = tmp_path / "secret.py"
    file_path.write_text('api_key = "abcdefgh12345678"\n')

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC001" for f in findings)


def test_ignores_secret_placeholders(tmp_path):
    file_path = tmp_path / "placeholder.py"
    file_path.write_text('api_key = "your_api_key"\n')

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC001" for f in findings)


def test_detects_pickle_loads(tmp_path):
    file_path = tmp_path / "pickle_test.py"
    file_path.write_text("pickle.loads(data)\n")

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC003" for f in findings)


def test_detects_pickle_load(tmp_path):
    file_path = tmp_path / "pickle_test.py"
    file_path.write_text("pickle.load(file_obj)\n")

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC003" for f in findings)


def test_detects_md5_and_sha1(tmp_path):
    file_path = tmp_path / "hash_test.py"
    file_path.write_text(
        "hashlib.md5(data)\n"
        "hashlib.sha1(data)\n"
    )

    _, findings = scan(file_path)

    assert sum(f.rule_id == "RG-SEC004" for f in findings) == 2


def test_detects_sql_percent_formatting(tmp_path):
    file_path = tmp_path / "sql_test.py"
    file_path.write_text('query = "SELECT * FROM users WHERE id = %s" % user_id\n')

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC002" for f in findings)


def test_detects_sql_format_method(tmp_path):
    file_path = tmp_path / "sql_test.py"
    file_path.write_text(
        'query = "SELECT * FROM users WHERE id = {}".format(user_id)\n'
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC002" for f in findings)


def test_detects_sql_f_string(tmp_path):
    file_path = tmp_path / "sql_test.py"
    file_path.write_text(
        'query = f"SELECT * FROM users WHERE id = {user_id}"\n'
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC002" for f in findings)


def test_detects_os_system_command_execution(tmp_path):
    file_path = tmp_path / "command.py"
    file_path.write_text(
        "import os\n"
        "os.system(user_input)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC005" for f in findings)


def test_detects_subprocess_shell_true(tmp_path):
    file_path = tmp_path / "command.py"
    file_path.write_text(
        "import subprocess\n"
        "subprocess.run(user_input, shell=True)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC005" for f in findings)


def test_ignores_safe_subprocess_argument_list(tmp_path):
    file_path = tmp_path / "command.py"
    file_path.write_text(
        "import subprocess\n"
        "subprocess.run(['echo', user_input], check=True)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC005" for f in findings)


def test_detects_open_with_variable_path(tmp_path):
    file_path = tmp_path / "path_test.py"
    file_path.write_text(
        "filename = user_input\n"
        "open(filename)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC006" for f in findings)


def test_detects_path_join_with_variable(tmp_path):
    file_path = tmp_path / "path_test.py"
    file_path.write_text(
        "from pathlib import Path\n"
        "path = Path('/var/data') / user_input\n"
        "open(path)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC006" for f in findings)

def test_detects_unsafe_yaml_load(tmp_path):
    file_path = tmp_path / "yaml_test.py"
    file_path.write_text(
        "import yaml\n"
        "data = yaml.load(stream)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC007" for f in findings)


def test_detects_yaml_unsafe_load(tmp_path):
    file_path = tmp_path / "yaml_test.py"
    file_path.write_text(
        "import yaml\n"
        "data = yaml.unsafe_load(stream)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC007" for f in findings)


def test_ignores_safe_yaml_load(tmp_path):
    file_path = tmp_path / "yaml_test.py"
    file_path.write_text(
        "import yaml\n"
        "data = yaml.safe_load(stream)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC007" for f in findings)


def test_ignores_yaml_load_with_safe_loader(tmp_path):
    file_path = tmp_path / "yaml_test.py"
    file_path.write_text(
        "import yaml\n"
        "data = yaml.load(stream, Loader=yaml.SafeLoader)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC007" for f in findings)


def test_detects_requests_get_with_verify_false(tmp_path):
    file_path = tmp_path / "tls_test.py"
    file_path.write_text(
        "import requests\n"
        "response = requests.get(url, verify=False)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC008" for f in findings)


def test_detects_requests_post_with_verify_false(tmp_path):
    file_path = tmp_path / "tls_test.py"
    file_path.write_text(
        "import requests\n"
        "response = requests.post(url, verify=False)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC008" for f in findings)


def test_detects_unverified_ssl_context(tmp_path):
    file_path = tmp_path / "ssl_test.py"
    file_path.write_text(
        "import ssl\n"
        "context = ssl._create_unverified_context()\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC008" for f in findings)


def test_ignores_requests_with_verify_true(tmp_path):
    file_path = tmp_path / "tls_test.py"
    file_path.write_text(
        "import requests\n"
        "response = requests.get(url, verify=True)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC008" for f in findings)


def test_ignores_requests_without_verify_argument(tmp_path):
    file_path = tmp_path / "tls_test.py"
    file_path.write_text(
        "import requests\n"
        "response = requests.get(url)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC008" for f in findings)


def test_detects_hardcoded_jwt_token(tmp_path):
    file_path = tmp_path / "jwt_test.py"
    file_path.write_text(
        'token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature123"\n'
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC009" for f in findings)


def test_ignores_ordinary_token_string(tmp_path):
    file_path = tmp_path / "jwt_test.py"
    file_path.write_text(
        'token = "this-is-an-ordinary-token"\n'
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC009" for f in findings)


def test_ignores_jwt_placeholder(tmp_path):
    file_path = tmp_path / "jwt_test.py"
    file_path.write_text(
        'token = "eyJplaceholder.eyJplaceholder.eyJplaceholder"\n'
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC009" for f in findings)

def test_detects_des_encryption(tmp_path):
    file_path = tmp_path / "crypto_test.py"
    file_path.write_text(
        "from Crypto.Cipher import DES\n"
        "cipher = DES.new(key, DES.MODE_ECB)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC010" for f in findings)


def test_detects_arc4_encryption(tmp_path):
    file_path = tmp_path / "crypto_test.py"
    file_path.write_text(
        "from Crypto.Cipher import ARC4\n"
        "cipher = ARC4.new(key)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC010" for f in findings)


def test_ignores_aes_encryption(tmp_path):
    file_path = tmp_path / "crypto_test.py"
    file_path.write_text(
        "from Crypto.Cipher import AES\n"
        "cipher = AES.new(key, AES.MODE_GCM)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC010" for f in findings)


def test_detects_direct_sha256_password_hashing(tmp_path):
    file_path = tmp_path / "password_test.py"
    file_path.write_text(
        "import hashlib\n"
        "password_hash = hashlib.sha256(password.encode()).hexdigest()\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC011" for f in findings)


def test_detects_direct_sha512_password_hashing(tmp_path):
    file_path = tmp_path / "password_test.py"
    file_path.write_text(
        "import hashlib\n"
        "password_hash = hashlib.sha512(password.encode()).hexdigest()\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC011" for f in findings)


def test_ignores_sha256_for_non_password_data(tmp_path):
    file_path = tmp_path / "hash_test.py"
    file_path.write_text(
        "import hashlib\n"
        "file_hash = hashlib.sha256(file_contents).hexdigest()\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC011" for f in findings)


def test_detects_random_password_reset_token(tmp_path):
    file_path = tmp_path / "random_test.py"
    file_path.write_text(
        "import random\n"
        "reset_token = random.randint(100000, 999999)\n"
    )

    _, findings = scan(file_path)

    assert any(f.rule_id == "RG-SEC012" for f in findings)


def test_ignores_random_number_for_game_score(tmp_path):
    file_path = tmp_path / "game_test.py"
    file_path.write_text(
        "import random\n"
        "game_score = random.randint(1, 100)\n"
    )

    _, findings = scan(file_path)

    assert not any(f.rule_id == "RG-SEC012" for f in findings)
