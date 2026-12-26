"""주소를 어떻게 확인했는지에 따라 서버 코드 검사가 달라지는지 본다."""

import pytest

from lab.code_check import check_code

START = 'ALLOWED = {"a.example"}\n@app.get("/go")\ndef go():\n    url = request.args["url"]\n'
END = "        abort(400)\n    return requests.get(url, allow_redirects=False).text\n"


def keys(middle, end=END):
    return {i.key for i in check_code(START + middle + end, lang="python").issues}


@pytest.mark.parametrize("middle", [
    "    if urlsplit(url).hostname not in ALLOWED:\n",
    "    if not urlparse(url).hostname in ALLOWED:\n",
    "    host = urllib.parse.urlsplit(url).netloc\n    if host not in ALLOWED:\n",
    "    parts = urlsplit(url)\n    if parts.scheme != 'https' or parts.hostname != 'a.example':\n",
    "    parts = urlsplit(url)\n    host = parts.hostname\n    if host not in ALLOWED:\n",
    "    if not url.startswith('https://a.example/'):\n",
])
def test_checked_host_is_not_ssrf(middle):
    assert "ssrf" not in keys(middle)


@pytest.mark.parametrize("middle", [
    "    if urlsplit(url).scheme != 'https':\n",
    "    if urlsplit(url).hostname in ALLOWED:\n",
    "    if not url.startswith('https://a.example'):\n",
    "    if not url.startswith(('http://', 'https://')):\n",
    "    if urlsplit(url).hostname not in request.args.getlist('ok'):\n",
    "    host = urlsplit(url).hostname\n    url = request.args['other']\n    if host not in ALLOWED:\n",
])
def test_weak_check_is_still_ssrf(middle):
    assert "ssrf" in keys(middle)


def test_checked_host_does_not_make_sql_safe():
    end = "        abort(400)\n    db.execute(f\"SELECT * FROM links WHERE url = '{url}'\")\n"
    assert "sqli" in keys("    if urlsplit(url).hostname not in ALLOWED:\n", end)


def test_inside_path_check_for_redirect():
    end = "        abort(400)\n    return redirect(url)\n"
    assert "redirect" in keys("    if not url.startswith('/'):\n", end)
    assert "redirect" not in keys("    if not url.startswith('/') or url.startswith('//'):\n", end)
