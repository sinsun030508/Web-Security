"""Elasticsearch·OpenSearch의 elasticsearch.yml, opensearch.yml에서 인증 끔, 바깥 주소 열림, 평문 통신, 위험한 허용을 찾는다.

적힌 값만 본다. 적혀 있지 않은 것은 기본값이고, 기본값은 판마다 달라서 여기서 정하지 않는다.
확인한 기준: 공식 설정 문서의 설명(elastic.co, opensearch.org)과 적힌 값의 뜻.
"""

import re
from dataclasses import dataclass, field

from flask import render_template, request

from lab.ssh_tool import Finding
from lab.sent import sent_text

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
KEYVAL = re.compile(r"^[ \t]*([a-z][a-z0-9_.\-]{0,120})[ \t]*:[ \t]*([^\n#]{0,300}?)[ \t]*(?:#[^\n]{0,300})?$", re.M)
KNOWN_PREFIXES = ("cluster.", "node.", "network.", "http.", "transport.", "xpack.", "discovery.", "path.", "action.", "reindex.", "script.", "bootstrap.")
MAX_LISTED = 15
LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


@dataclass
class Looked:
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def read_settings(text):
    """적힌 값만 모은 사전. 같은 이름이 여러 번 나오면 마지막 것이 이긴다(엘라스틱서치와 같다). 값의 따옴표는 벗긴다."""
    settings = {}
    for name, raw in KEYVAL.findall(text[:2_000_000]):
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        settings[name] = value
    return settings


def is_elastic(text):
    """엘라스틱서치나 오픈서치 설정 모양인가(알려진 이름이 한 줄 이상)."""
    if not isinstance(text, str) or len(text) > 20_000_000:
        return False
    return any(name.startswith(KNOWN_PREFIXES) for name, _ in KEYVAL.findall(text[:2_000_000]))


def is_on(value):
    return value is not None and value.lower() == "true"


def is_off(value):
    return value is not None and value.lower() == "false"


def look_elastic(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("`elasticsearch.yml`이나 `opensearch.yml` 파일을 올리거나 내용을 붙여 넣으세요.")
    if not is_elastic(text):
        raise ValueError("엘라스틱서치나 오픈서치의 설정 파일이 아닌 것 같습니다. `xpack.`이나 `network.host`처럼 `이름: 값`으로 적힌 줄이 있어야 합니다.")
    s = read_settings(text)
    out = Looked()

    def add(severity, title, proof, why, fix):
        proof = list(proof)
        out.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))

    security_off = is_off(s.get("xpack.security.enabled"))
    bind = s.get("network.host", s.get("http.host", ""))
    open_bind = bool(bind) and bind.strip("[]\"' ") not in ("127.0.0.1", "localhost", "::1") and bind != "_local_"
    if security_off:
        add(HIGH, "보안 기능이 꺼져 있음", ["xpack.security.enabled: false"],
            "인증이 없으면 이 주소에 닿을 수 있는 누구든 데이터를 읽고 지울 수 있습니다.",
            "xpack.security.enabled를 true로 바꾸고 사용자와 역할을 만드세요. 외부에 열 계획이 없다면 주소를 127.0.0.1로 두세요.")
    if open_bind and security_off:
        add(HIGH, "인증 없이 바깥 주소에 열림", [f"network.host: {bind}"],
            "바깥 주소에 열린 데이터베이스에 인증이 없으면 인터넷의 누구든 접근할 수 있습니다.",
            "보안을 켜고, 꼭 필요한 주소만 여세요. 방화벽으로 이 포트를 막는 것도 함께 하세요.")
    elif open_bind:
        add(MIDDLE, "바깥 주소에 열림", [f"network.host: {bind}"],
            "보안을 켰더라도 바깥에 열려 있으면 로그인 시도를 받게 됩니다.",
            "필요 없다면 127.0.0.1로 바꾸고, 필요하다면 방화벽으로 허락한 곳만 여세요.")
    if is_on(s.get("xpack.security.enabled")) and is_off(s.get("xpack.security.http.ssl.enabled")):
        add(MIDDLE, "HTTP 통신이 암호화되지 않음", ["xpack.security.http.ssl.enabled: false"],
            "로그인 정보와 데이터가 평문으로 오갑니다.",
            "xpack.security.http.ssl.enabled를 true로 하고 인증서를 설정하세요.")
    if is_on(s.get("xpack.security.enabled")) and is_off(s.get("xpack.security.transport.ssl.enabled")) and "discovery.seed_hosts" in s:
        add(MIDDLE, "노드끼리 주고받는 통신이 암호화되지 않음", ["xpack.security.transport.ssl.enabled: false"],
            "여러 노드가 평문으로 데이터를 주고받습니다. 같은 네트워크의 누구든 읽을 수 있습니다.",
            "xpack.security.transport.ssl.enabled를 true로 하고 노드 인증서를 설정하세요.")
    anon = s.get("xpack.security.authc.anonymous.roles", "")
    if anon and anon.lower() not in ("", "[]", "none"):
        add(MIDDLE, "익명 접속에 권한이 주어짐", [f"xpack.security.authc.anonymous.roles: {anon}"],
            "로그인 없이 들어온 사람에게도 권한이 주어집니다.",
            "익명 역할을 빼세요. 꼭 필요하다면 읽기 전용의 좁은 역할만 주세요.")
    whitelist = s.get("reindex.remote.whitelist", "")
    if "*" in whitelist:
        add(HIGH, "재색인이 아무 주소나 읽을 수 있음", [f"reindex.remote.whitelist: {whitelist}"],
            "서버가 임의의 바깥 주소에서 데이터를 가져올 수 있어서, 내부 주소를 읽는 데 쓰일 수 있습니다.",
            "와일드카드(*)를 빼고 믿는 주소만 적으세요.")
    if is_on(s.get("http.cors.enabled")) and s.get("http.cors.allow-origin", "") in ("*", "/.*/"):
        add(HIGH, "모든 웹 사이트에서 데이터 요청을 허용", [f"http.cors.allow-origin: {s.get('http.cors.allow-origin')}"],
            "다른 사이트의 자바스크립트가 방문자의 브라우저를 거쳐 이 서버를 읽을 수 있습니다.",
            "allow-origin에는 믿는 주소만 적으세요.")
    if is_off(s.get("action.destructive_requires_name")):
        add(LOW, "이름 없이 여러 인덱스를 지울 수 있음", ["action.destructive_requires_name: false"],
            "`*` 같은 와일드카드로 인덱스 전체를 실수로 지울 수 있습니다.",
            "action.destructive_requires_name을 true로 두세요.")
    if "xpack.security.enabled" not in s and open_bind:
        out.notes.append("보안 설정 줄이 없습니다. 기본값은 판마다 다르므로, 실제 버전의 기본값을 확인하세요.")
    return out


SAMPLES = {
    "weak": ("보안이 꺼진 서버", "cluster.name: logs\n"
             "network.host: 0.0.0.0\n"
             "http.port: 9200\n"
             "xpack.security.enabled: false\n"
             "reindex.remote.whitelist: \"*\"\n"
             "http.cors.enabled: true\n"
             "http.cors.allow-origin: \"*\"\n"
             "action.destructive_requires_name: false\n"),
    "good": ("안전하게 설정한 서버", "cluster.name: logs\n"
             "network.host: 127.0.0.1\n"
             "xpack.security.enabled: true\n"
             "xpack.security.http.ssl.enabled: true\n"
             "xpack.security.transport.ssl.enabled: true\n"
             "action.destructive_requires_name: true\n"),
}


def register(app):
    @app.route("/tools/elastic", methods=["GET", "POST"])
    def elastic_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_elastic(sample[1] if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("elastic_tool.html", looked=looked, error=error, samples=SAMPLES)
