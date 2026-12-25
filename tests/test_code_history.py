import shutil
import subprocess

import pytest

from lab import code_history
from lab.code_history import as_text, scan

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="Git이 설치된 곳에서만 확인")


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                        "-c", "core.autocrlf=false", "-c", "core.hooksPath=none", *args], check=True, capture_output=True)

    def commit(message="x", **files):
        for name, text in files.items():
            path = tmp_path / name.replace("__", "/").replace("_dot_", ".")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, "utf-8")
        git("add", "-A")
        git("commit", "-q", "--allow-empty", "-m", message)
    git("init", "-q")
    commit.git, commit.path = git, tmp_path
    return commit


def test_removed_secret_is_still_found(repo):
    repo(app_dot_py='API_KEY = "a8f5f167f44f4964"\nDB = "postgres://shop:hunter22@db/shop"\nname = "hello world"\n')
    repo(app_dot_py='import os\nAPI_KEY = os.environ["API_KEY"]\nDB = "postgres://shop:hunter22@db/shop"\n')
    found, more = scan(repo.path)
    assert not more and {(f.kind, f.name, f.still) for f in found} == {
        ("비밀 값", "API_KEY", False), ("주소에 적힌 비밀번호", "postgres://", True)}
    text = as_text("shop", found, more)
    assert "a8f5f167" not in text and "hunter22" not in text and "지웠지만 기록에 남아 있음" in text and "새로 발급" in text


def test_files_settings_and_other_branches(repo):
    repo(_dot_env="SMTP_PASSWORD=mailpass99\nDEBUG=1\n", _dot_env_dot_example="SMTP_PASSWORD=change-me-now\n")
    repo.git("checkout", "-q", "-b", "old")
    repo(한글__키_dot_js='const jwtSecret = "branch-only-1";\n')
    repo.git("checkout", "-q", "-")
    repo.git("rm", "-q", ".env")
    repo("지움")
    found = {(f.name, f.still, f.practice) for f in scan(repo.path)[0]}
    assert {(".env", False, False), ("SMTP_PASSWORD", False, False), ("jwtSecret", False, False), ("SMTP_PASSWORD", True, True)} == found


def test_private_key_and_tests_folder(repo):
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB"
    repo(deploy_dot_txt=f"-----BEGIN PRIVATE KEY-----\n{body}\n", reader_dot_py='START = "-----BEGIN PRIVATE KEY-----"\nEND = "x"\n',
         tests__test_a_dot_py='password = "only-for-test"\n')
    found = scan(repo.path)[0]
    assert [(f.kind, f.practice) for f in found] == [("비밀 키 파일", False), ("비밀 값", True)]
    assert body not in as_text("a", found, False)


def test_command_line(repo, tmp_path_factory, capsys):
    repo(a_dot_py="x = 1\n")
    assert code_history.main([str(repo.path)]) == 0 and "찾지 못했습니다" in capsys.readouterr().out
    out = repo.path / "r.txt"
    assert code_history.main([str(repo.path), "--out", str(out)]) == 0 and out.read_text("utf-8")
    assert code_history.main([str(repo.path / "none")]) == 1


def test_empty_repository(repo):
    assert scan(repo.path) == ([], False)


def test_real_code_is_shown_before_test_file(repo):
    repo(tests__test_a_dot_py='password = "shared-pw-1"\n')
    repo(app_dot_py='password = "shared-pw-1"\n')
    repo(tests__test_b_dot_py='password = "shared-pw-1"\n')
    assert [(f.file, f.practice) for f in scan(repo.path)[0]] == [("app.py", False)]
