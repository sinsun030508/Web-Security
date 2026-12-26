"""스크립트 지문 만들기: openssl과 진짜 브라우저 규칙에 맞는지, 태그를 바르게 고치는지."""

import base64
import io
import shutil
import subprocess

import pytest

from lab import integrity_tool
from lab.integrity_tool import SAMPLE, check, fingerprint, seal
from tests.test_code_check import client, send  # noqa: F401

DATA = b"alert(1)\n"


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl과 견준다")
def test_same_as_openssl():
    made = subprocess.run(["openssl", "dgst", "-sha384", "-binary"], input=DATA, capture_output=True, check=True).stdout
    assert fingerprint(DATA) == "sha384-" + base64.b64encode(made).decode()


def test_check_like_a_browser():
    good, strong = fingerprint(DATA), fingerprint(DATA, "sha512")
    wrong = fingerprint(b"x")
    assert check(DATA, good)[1:] == check(DATA, f"{wrong} {good}")[1:] == check(DATA, good + "?later")[1:] == (True, True)
    assert check(DATA, wrong)[1:] == (False, True)
    assert check(DATA, f"{good} {fingerprint(b'x', 'sha512')}")[1:] == (False, True)  # 가장 센 것만 본다
    assert check(DATA, f"{wrong} {strong}")[1:] == (True, True)
    assert check(DATA, "md5-abcd")[1:] == check(DATA, "")[1:] == (True, False)


def test_tags():
    made = seal(DATA, '<script defer src="https://cdn.example/a@1.2.3/a.js?x=1&amp;y=2"></script>')
    assert made.tag.startswith('<script src="https://cdn.example/a@1.2.3/a.js?x=1&amp;y=2" defer\n') and 'crossorigin="anonymous"' in made.tag and "없어" in made.verdict and not made.notes
    assert "crossorigin" not in seal(DATA, "/static/a.js").tag and seal(DATA, "https://cdn.example/a@1.2.3/a.css").tag.startswith("<link rel=")
    assert '<script src="https://cdn.example/"' not in seal(DATA, '<script src=\'https://cdn.example/"><script>\'></script>').tag
    noted = seal(DATA, f'<script src="http://cdn.example/a@latest/a.js" integrity="{fingerprint(DATA)}"></script>')
    assert noted.good and len(noted.notes) == 3
    assert not seal(*[t.encode() if n == 0 else t for n, t in enumerate(SAMPLE)]).good


def test_screen(client):  # noqa: F811
    assert "지문이 다릅니다" in send(client, "/tools/integrity", sample="1").text
    page = send(client, "/tools/integrity", file=(io.BytesIO(DATA), "a.js"), tag="/a.js").text
    assert fingerprint(DATA) in page.replace("&#43;", "+") and "붙여 넣은 글은" not in page
    assert fingerprint(DATA) in send(client, "/tools/integrity", text="alert(1)\r\n").text.replace("&#43;", "+")
    assert "붙여 넣어 주세요" in send(client, "/tools/integrity").text
    assert "너무 큽니다" in send(client, "/tools/integrity", file=(io.BytesIO(b"a" * (integrity_tool.MAX_FILE + 1)), "a.js")).text
