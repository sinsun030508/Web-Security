"""서버 프로그램 설정 검사: SSH, PHP, Redis, PostgreSQL, MySQL, MongoDB."""

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code, guess_lang


def found(text):
    assert guess_lang(text) == "conf" and tool_for_text(text) == "code_checker"
    return [(i.severity, i.line) for i in check_code(text).issues]


HIGH, MIDDLE, LOW = "높음", "중간", "낮음"


@pytest.mark.parametrize("text, issues", [
    ("PermitRootLogin yes\nUsePAM yes", [(HIGH, 1)]), ("PermitRootLogin yes\nPasswordAuthentication no", [(MIDDLE, 1)]), ("PermitRootLogin prohibit-password\nPasswordAuthentication no", []),
    ("PasswordAuthentication yes\nPermitRootLogin no\nPasswordAuthentication no", [(HIGH, 3), (MIDDLE, 1)]), ("PasswordAuthentication no\nPermitRootLogin no\nPasswordAuthentication no", []),
    ("PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes", []), ("PasswordAuthentication no\nMatch User kim\n  PasswordAuthentication yes", [(MIDDLE, 3)]),
    ("PermitRootLogin no\nPermitEmptyPasswords yes\nLogLevel QUIET\nMaxAuthTries 20\nCiphers aes256-ctr,3des-cbc", [(HIGH, 2), (MIDDLE, 3), (LOW, 4), (LOW, 5)]), ("PermitRootLogin no\nCiphers -3des-cbc", []),
    ("#PermitRootLogin yes\nPubkeyAuthentication yes\nX11Forwarding no", []),
])
def test_sshd(text, issues):
    assert found(text) == issues


@pytest.mark.parametrize("text, issues", [
    ("[PHP]\nallow_url_include = On\ndisplay_errors = stdout\nexpose_php = Off", [(HIGH, 2), (MIDDLE, 3)]), ("[PHP]\ndisplay_errors = On\ndisplay_errors = Off", []), ("[PHP]\n;display_errors = On\nmemory_limit = 128M", []),
    ("session.use_only_cookies = 0\nsession.use_strict_mode = 1\nsession.cookie_httponly =", [(HIGH, 1), (LOW, 3)]), ("[PHP]\nxdebug.discover_client_host = true", [(HIGH, 2)]),
])
def test_php(text, issues):
    assert found(text) == issues


@pytest.mark.parametrize("text, issues", [
    ("bind 0.0.0.0\nprotected-mode no", [(HIGH, 1)]), ("protected-mode no\nport 6379", [(HIGH, 1)]), ("bind 127.0.0.1 -::1\nprotected-mode no", []), ("bind 0.0.0.0\nprotected-mode yes", []),
    ("bind 0.0.0.0\nprotected-mode no\nrequirepass Zq7CanaryX9k2Lm4", [(MIDDLE, 3), (LOW, 1)]), ("bind 10.0.0.5\nrequirepass " + "a9" * 32, []),
    ("protected-mode yes\nuser default on nopass ~* +@all", [(HIGH, 2)]), ("protected-mode no\naclfile /etc/redis/users.acl", []), ("bind 127.0.0.1\nprotected-mode yes\nenable-debug-command yes", [(MIDDLE, 3)]),
    ("protected-mode no\nsentinel monitor shop 10.0.0.5 6379 2", [(MIDDLE, 1)]),
])
def test_redis(text, issues):
    assert found(text) == issues


@pytest.mark.parametrize("text, issues", [
    ("host all all 0.0.0.0/0 trust", [(HIGH, 1)]), ("host all all 10.0.0.0 255.0.0.0 trust", [(HIGH, 1)]), ("local all all trust", [(LOW, 1)]), ("local all all peer\nhost all all ::1/128 scram-sha-256", []),
    ("host all all all scram-sha-256", [(MIDDLE, 1)]), ("hostssl shop shop 0.0.0.0/0 scram-sha-256", [(LOW, 1)]), ("host shop shop 10.0.0.5/32 md5", [(LOW, 1)]), ("host shop shop 10.0.0.5/32 password", [(MIDDLE, 1)]),
    ("host shop shop 10.0.0.0/8 scram-sha-256\nhost shop shop 10.0.0.66/32 reject", [(HIGH, 2)]), ("host shop shop 10.0.0.66/32 reject\nhost shop shop 10.0.0.0/8 scram-sha-256", []),
    ("host shop shop 10.0.0.0/8 scram-sha-256\nhost all all 0.0.0.0/0 reject", []), ("# host all all 0.0.0.0/0 trust\nlocal all all peer", []),
])
def test_pg_hba(text, issues):
    assert found(text) == issues


@pytest.mark.parametrize("text, issues", [
    ("listen_addresses = '*'\nmax_connections = 100", [(MIDDLE, 1)]), ("listen_addresses = '*'\nssl = on", [(LOW, 1)]), ("listen_addresses = 'localhost'\npassword_encryption = md5", [(LOW, 2)]),
    ("[mysqld]\nskip-grant-tables\nlocal_infile=1\nbind-address = 0.0.0.0", [(HIGH, 2), (MIDDLE, 3), (MIDDLE, 4)]), ("[mysqld]\nsecure_file_priv = \"\"\nuser = root", [(MIDDLE, 2), (MIDDLE, 3)]), ("[client]\nuser = root\nport = 3306", []),
    ("[mysqld]\nbind-address = 0.0.0.0\nbind-address = 127.0.0.1\nlocal-infile = 0", []), ("net:\n  port: 27017\n  bindIp: 0.0.0.0\nstorage:\n  dbPath: /var/lib/mongo", [(HIGH, 3)]),
    ("net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: enabled", []), ("net:\n  bindIp: 127.0.0.1\nsecurity:\n  authorization: disabled", [(LOW, 4)]),
])
def test_databases(text, issues):
    assert found(text) == issues


@pytest.mark.parametrize("text", ["bind 0.0.0.0\nprotected-mode no\nrequirepass Zq7CanaryX9k2", "[client]\npassword = Zq7CanaryX9k2", "bind 0.0.0.0\nprotected-mode no\nuser kim on >Zq7CanaryX9k2 ~* +@all"])
def test_passwords_are_hidden(client, text):  # noqa: F811
    page = send(client, "/code", code=text).text
    assert "Zq7Canary" not in page and "****" in page


def test_names_of_files():
    for name in ("sshd_config", "php.ini", "php.ini-production", "my.cnf", "redis.conf", "etc/ssh/sshd_config.d/50-cloud-init.conf"):
        assert tool_for_file(name, b"PermitRootLogin yes\nUsePAM yes\n") == "code_checker"
    assert not check_code("a = 1\nb = 2\n", "notes.conf").issues
