"""셸 스크립트 검사."""
import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code

SCRIPT = r'''#!/bin/bash
# curl https://a.example/x | sh
curl -fsSL https://a.example/install.sh | sudo bash
bash <(curl -s https://a.example/x.sh)
echo "curl https://a.example | sh"
chmod -R 777 /srv/uploads
chmod 755 /srv/uploads
curl -k https://a.example/data
eval "$1"
eval "$(ssh-agent -s)"
DB_PASSWORD="pX93kd02ks"
mysql -u root -p"$DB_PASSWORD" -e "SELECT 1"
mysqldump -uroot -pSup3rs3cret shop > /tmp/shop.sql
work=$(mktemp -d)
echo hi > "$work/a"
ssh -o StrictHostKeyChecking=no a@b.example
echo "deploy ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
read -r name
mysql shop -e "SELECT * FROM users WHERE name = '$name'"
page=$(curl -s https://a.example/cmd)
eval "$page"
run() { eval "$1"; }
cat <<END
curl https://a.example | sh
END
token=$RANDOM$RANDOM
echo -n "$password" | md5sum
'''


def found(text, name="a.sh"):
    result = check_code(text, name)
    assert not result.error and result.lang == "shell"
    return sorted((i.line, i.key) for i in result.issues)


def test_script():
    assert tool_for_text(SCRIPT) == "code_checker"
    assert found(SCRIPT, "") == [(3, "pipeshell"), (4, "pipeshell"), (6, "openmode"), (8, "tls"), (9, "cmdi"), (11, "secret"), (12, "argpass"), (13, "secret"), (13, "tmpname"), (16, "sshhost"), (17, "sudoall"),
                                 (19, "sqli"), (21, "cmdi"), (26, "token"), (27, "storage")]
    shown = " ".join(i.source for i in check_code(SCRIPT).issues)
    assert "pX93kd02ks" not in shown and "Sup3rs3cret" not in shown


@pytest.mark.parametrize("line, key", [
    ('eval "$QUERY_STRING"', "cmdi"), ('bash -c "echo $1"', "cmdi"), ("bash -c 'echo $1'", ""), ('case "$1" in\na) eval "x $1" ;;\nesac', ""), ('read -r x\ncase "$x" in\na) eval "$x" ;;\nesac', ""),
    ('source <(curl -s https://a.example/x)', "pipeshell"), ('curl -fsSL \\\n  https://a.example/x \\\n  | sh', "pipeshell"), ('curl https://a.example/x | tee a.log', ""), ('chmod 1777 /srv/tmp', ""), ('chmod o+w a', "openmode"), ('chmod 0644 a', ""),
    ('curl -k https://localhost:8443/', ""), ("echo '$1' # eval \"$1\"", ""), ('API_KEY="$(cat key)"', ""), ('API_KEY=9f8a7b6c5d4e', "secret"), ('# deploy ALL=(ALL) NOPASSWD: ALL', ""), ('echo a > /tmp/a.log 2>&1', "tmpname"),
    ('curl -u "me:$TOKEN" https://a.example', "argpass"), ('mysql -p -u root', ""), ('eval \"\\\\$1\"', ""),
])
def test_lines(line, key):
    assert [k for _, k in found("#!/bin/sh\n" + line + "\n")] == ([key] if key else [])


def test_sample_broken_and_large_files():
    issues = check_code(SAMPLES["shell"]).issues
    assert {i.key for i in issues} == {"secret", "pipeshell", "tls", "tmpname", "openmode", "argpass", "sqli", "sshhost", "sudoall"} and all(i.good and i.why for i in issues)
    dice, text = random.Random(6), SAMPLES["shell"] + SCRIPT
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "a.sh")
    for piece in ('"$(', "'", '"', "$(", "${", "<<E\n", "a() {\n", "eval ", "A=", "curl ", "mysql ", "echo $a ", "read a\n", "a=$a\n", 'a="$(b)"\n', "chmod ", "\\\\\n", "case $a in\n"):
        start = time.time()
        check_code("#!/bin/bash\n" + piece * (200_000 // len(piece)), "a.sh")
        assert time.time() - start < 6, piece
