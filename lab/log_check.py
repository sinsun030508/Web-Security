"""접속 기록 분석: nginx·Apache·IIS와 AWS(S3, CloudFront, 로드 밸런서)의 기록에서 공격한 주소와 통했을지 모르는 공격을 찾는다.

공격 문자열 규칙은 공격 탐지 로그(/logs), 패킷 자동 분석과 같다. 접속 기록에는 POST 본문과 응답 내용이 없어서
주소에 담긴 공격만 보이고, 통했는지는 응답 코드로 짐작만 할 수 있다.

실행: python -m lab.log_check access.log
      python -m lab.log_check access.log.gz --out 보고서.txt
"""

import argparse
import gzip
import io
import ipaddress
import re
import sys
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from flask import Response, render_template, request

from lab.access_log import Reader
from lab.deep import TOPICS
from lab.docker_log import unwrap, web_rows
from lab.host_name import inner_address
from lab.pcap_auto import ATTACK_HELP, match_attacks
from lab.pcap_base import AI_ORDER, AI_ORDER_HELP, PASSWORD_FIELD, SEVERITY_ORDER, TOKEN_FIELD, VERDICTS, Finding, Findings, burst, clean, mask, show
from lab.pcap_block import nftables, windows
from lab.pcap_more import FILE_END, LDAP_GUESS, LETTERS, ONCE, SAME_COUNT, SQL_GUESS
from lab.pcap_web import JNDI, LDAP, TOOLS

MAX_LOG, MAX_LINES = 20_000_000, 300_000
BRUTE_COUNT, SWEEP_COUNT, ID_COUNT = 10, 20, 20
TRY_COUNT = 10  # 한 번 쓰는 값을 이만큼 틀리면 맞혀 보는 것으로 본다
SPREAD_COUNT, SPREAD_CLIENTS = 30, 5  # 여러 주소가 나눠서 하는 비밀번호 대입
FLOOD_COUNT, FLOOD_SECONDS = 300, 10
LOGIN = re.compile(r"login|signin|sign-in|logon|/auth\b|/session|wp-login|xmlrpc|/token\b|admin", re.I)
HIDDEN_FILE = re.compile(
    r"/\.(?:env|git/|svn/|aws/|ssh/|htpasswd|DS_Store|npmrc|bash_history)|/(?:id_rsa|wp-config\.php\W|web\.config|phpinfo\.php|server-status)|"
    r"/actuator/(?:env|heapdump|configprops)|\.(?:sql|bak|old|swp|pem|key|sqlite3?|kdbx)(?:\.gz|\.zip)?$|"
    r"/[\w.-]*(?:backup|dump)[\w.-]*\.(?:zip|tar|t?gz|7z|rar)$", re.I)
SCRIPT_IN_UPLOADS = re.compile(r"/(?:uploads?|files?|images?|img|media|attachments?|tmp)/(?:[^?]*/)?[^/?]+\.(?:php\d?|phtml|jsp|aspx?|cgi)$", re.I)


@dataclass
class Entry:
    no: int
    ts: float
    client: str
    method: str
    path: str
    params: list
    status: int
    agent: str
    referer: str
    who: str = ""  # S3에 요청한 계정. "-"는 로그인하지 않은 사람
    action: str = ""

    @property
    def url(self):
        shown = "&".join(f"{clean(k, 40)}={mask(v) if k.lower() == 'x-amz-signature' else show(k, v)}" for k, v in self.params[:10])
        return clean(self.path + ("?" + shown if shown else ""), 160)


@dataclass
class LogReport:
    name: str
    total: int
    skipped: int
    truncated: bool
    began: float
    ended: float
    zone: timezone
    findings: list[Finding]
    clients: list[tuple[str, int, int, int]]  # (주소, 요청, 오류 응답, 찾은 문제)
    statuses: list[tuple[str, int]]
    rules: list[tuple[str, str]] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list, repr=False)

    @property
    def counts(self):
        found = Counter(f.severity for f in self.findings)
        return [(s, found[s]) for s in SEVERITY_ORDER]

    @property
    def period(self):
        def text(ts):
            return datetime.fromtimestamp(ts, self.zone).strftime("%Y-%m-%d %H:%M:%S")
        return f"{text(self.began)} ~ {text(self.ended)}"


def to_entry(no, row, who="", action=""):
    ts, _zone, client, method, target, status, agent, referer = row
    path, _, query = target.partition("?")
    pairs = []
    for part in query.split("&")[:50]:
        name, equal, value = part.partition("=")
        if name or equal:
            pairs.append((decode(name), decode(value)) if equal else ("", decode(name)))
    return Entry(no, ts, client, method, decode(path, plus=False), pairs, status, agent, referer, who, action)


def decode(text, plus=True):
    """필터를 피하려고 두 번 바꿔 적은 값까지 푼다."""
    if plus:
        text = text.replace("+", " ")
    once = urllib.parse.unquote(text)
    return urllib.parse.unquote(once) if re.search(r"%[0-9a-f]{2}", once, re.I) else once


def judge(status):
    """응답 코드만으로 하는 판정: 내용은 기록에 없으므로 200이어도 '알 수 없음'이다."""
    return VERDICTS[2] if status in (400, 401, 403, 404, 405, 406, 410, 429) else VERDICTS[1]


def urgent(old, new):
    return min(old, new, key=VERDICTS.index)


def evidence(e):
    return f"{e.no}행 {e.method} {e.url} → {e.status}" + (f" (계정 {account(e.who)})" if e.who not in ("", "-") else "")


def account(who):
    """arn:aws:iam::111122223333:user/uploader → uploader"""
    name = who.rpartition(":")[2].partition("/")[2] if ":" in who else who
    return clean(name or who, 60) if ":" in who else clean(who, 8) + "…"


def find_strings(entries, out):
    for e in entries:
        for _name, _value, rule, severity, why in match_attacks(SimpleNamespace(hidden=set(), params=e.params, path=e.path)):
            deep, bad, good, fix = ATTACK_HELP[rule]
            verdict = judge(e.status)
            key = (rule, e.client, e.path if rule != "경로 조작 징후" else "")
            item = out.add(key, e.no, evidence(e), severity=severity, title=rule.replace("징후", "시도"),
                           where=f"{e.method} {clean(e.path, 100)}", why=why, fix=fix, filter="", deep=deep, actor=e.client,
                           verdict=verdict, bad=bad, good=good)
            item.verdict = urgent(item.verdict, verdict)
            if e.status >= 500 and "500번대" not in item.why:
                item.why += " 서버가 500번대 오류로 답한 적이 있어, 값이 SQL이나 명령까지 닿았을 수 있습니다. 먼저 확인하세요."
        if any(JNDI.search(text) for text in (e.agent, e.referer, e.path, *(v for _k, v in e.params))):
            out.add(("jndi", e.client), e.no, evidence(e), severity="높음", title="Log4Shell 시도", where=clean(e.path, 100),
                    why="기록 라이브러리(Log4j)가 이 문자열을 읽으면 공격자의 서버에서 코드를 받아 실행합니다.",
                    fix="Log4j를 2.17.1 이상으로 올리고, 서버가 바깥으로 접속하지 못하게 막습니다.", filter="", actor=e.client,
                    verdict=VERDICTS[1], deep="cmdi")
        if any(AI_ORDER.search(v[:5000]) for _k, v in e.params):
            out.add(("aiorder", e.client, e.path), e.no, evidence(e), severity="중간", title=AI_ORDER_HELP["title"], where=clean(e.path, 100), why=AI_ORDER_HELP["why"], fix=AI_ORDER_HELP["fix"], filter="",
                    actor=e.client, verdict=VERDICTS[1] if e.status < 400 or e.status >= 500 else VERDICTS[2], deep=AI_ORDER_HELP["deep"])
        tool = TOOLS.search(e.agent)
        if tool:
            out.add(("tool", e.client, tool.group().lower()), e.no, evidence(e), severity="중간", title="공격 도구 사용",
                    where=clean(tool.group()), why="취약점을 찾는 프로그램이 스스로 밝힌 이름이 기록에 남았습니다.",
                    fix="허락한 점검이 아니라면 이 주소를 막고, 같은 주소의 다른 요청을 살펴봅니다.", filter="", actor=e.client)


CLOSED = """resource "aws_s3_bucket_public_access_block" "shop" {
  bucket                  = aws_s3_bucket.shop.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}"""


def find_exposed(entries, out):
    for e in entries:
        opened = e.status in (200, 206)
        if HIDDEN_FILE.search(e.path[-500:]) and e.who in ("", "-"):  # 계정으로 받은 백업은 제 할 일일 수 있다
            if opened and e.method != "HEAD":
                out.add(("open", e.path), e.no, f"{evidence(e)} ({e.client})", severity="높음", title="숨겨야 할 파일이 열림",
                        where=clean(e.path, 100), why="설정, 백업, 저장소 파일을 바깥에서 내려받았습니다. 비밀번호나 키가 들어 있을 수 있습니다.",
                        fix=("백업은 비공개 저장소로 옮기고" if e.who else "파일을 웹 폴더 밖으로 옮기고") + ", 들어 있던 비밀번호와 키를 모두 새로 바꿉니다.", filter="", actor=e.client,
                        verdict=VERDICTS[0], deep="errors", bad="", good=CLOSED if e.who else "location ~ /\\.(?!well-known) { deny all; }  # nginx")
            else:
                out.add(("look", e.client), e.no, evidence(e), severity="낮음", title="숨은 파일을 찾아봄", where="여러 주소",
                        why="설정이나 백업 파일이 열려 있는지 확인하는 요청입니다. 인터넷에 있는 서버라면 매일 들어옵니다.",
                        fix="그런 파일이 웹 폴더에 없는지 확인합니다.", filter="", actor=e.client, verdict=VERDICTS[2], deep="errors")
        if opened and SCRIPT_IN_UPLOADS.search(e.path[-500:]):
            out.add(("shell", e.path), e.no, f"{evidence(e)} ({e.client})", severity="높음", title="올린 파일 폴더에서 스크립트가 실행됨",
                    where=clean(e.path, 100), why="사용자가 올린 파일이 서버에서 실행됐을 수 있습니다(웹셸). 서버 전체를 빼앗겼을 수 있습니다.",
                    fix="이 파일이 무엇인지 확인하고, 업로드 폴더에서는 스크립트를 실행하지 않게 합니다.", filter="", actor=e.client,
                    verdict=VERDICTS[1], deep="upload", good="location ^~ /uploads/ { types { } default_type application/octet-stream; }  # nginx")
        for name, value in e.params:
            if value and not e.action and (PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name)):
                out.add(("url", e.path, name), e.no, evidence(e), severity="중간", title="비밀 값이 주소에 담겨 기록에 남음",
                        where=f"{clean(e.path, 80)} 의 {clean(name, 40)}",
                        why="주소는 접속 기록, 방문 기록, Referer 헤더에 남아 여러 곳으로 퍼집니다.",
                        fix="비밀번호와 토큰은 POST 본문이나 헤더로 보내고, 이미 남은 값은 새로 바꿉니다.", filter="", deep="hostreset")


def find_storage(entries, out):
    """저장소(S3) 기록에만 있는 것: 로그인하지 않은 사람이 한 일, 처음 보는 곳에서 쓴 열쇠."""
    homes = defaultdict(Counter)
    for e in entries:
        done = 200 <= e.status < 300
        if e.who == "-" and done and re.fullmatch(r"REST\.GET\.BUCKET(?:VERSIONS)?", e.action):
            out.add(("list", e.client), e.no, evidence(e), severity="높음", title="로그인 없이 저장소의 파일 목록을 봄", where=clean(e.path, 100),
                    why="목록이 열려 있으면 이름을 몰라도 안에 있는 파일을 하나씩 모두 받아 갈 수 있습니다.",
                    fix="공개 막기를 켜고, 정책에서 `s3:ListBucket`을 지웁니다. 그 주소가 이어서 받아 간 파일을 확인합니다.", filter="", actor=e.client,
                    verdict=VERDICTS[0], deep="access", good=CLOSED)
        elif e.who == "-" and done and re.match(r"REST\.(?:PUT|POST|DELETE|COPY)\.", e.action):
            out.add(("write", e.client), e.no, evidence(e), severity="높음", title="로그인 없이 저장소의 파일을 바꿈", where=clean(e.path, 100),
                    why="누구나 파일을 올리거나 지울 수 있습니다. 홈페이지가 쓰는 스크립트를 바꿔치기할 수도 있습니다.",
                    fix="공개 막기를 켜고, 바뀐 파일은 예전 판으로 되돌립니다.", filter="", actor=e.client, verdict=VERDICTS[0], deep="access", good=CLOSED)
        # 서버의 역할(role)은 주소가 자주 바뀌고, 서명한 링크는 손님의 주소로 열린다. 사람이나 프로그램에 준 열쇠만 본다.
        if ":user/" not in e.who or any(name.lower() == "x-amz-signature" for name, _v in e.params):
            continue
        seen = homes[e.who]
        usual, count = seen.most_common(1)[0] if seen else ("", 0)
        if count >= 3 and e.client not in seen:
            out.add((e.who, e.client), e.no, evidence(e), severity="중간", title="저장소 열쇠를 처음 보는 주소에서 씀", where=f"계정 {account(e.who)}",
                    why=f"이 계정은 그때까지 {usual}에서 주로 쓰였습니다. 열쇠가 새어 나갔을 수도 있고, 일하는 곳이 바뀐 것일 수도 있습니다.",
                    fix="쓴 사람이 없다면 열쇠를 바로 끄고 새로 만듭니다. 이 주소가 받아 간 파일도 확인합니다.", filter="", actor=e.client,
                    verdict=VERDICTS[1], deep="storage")
        else:
            seen[e.client] += 1


def find_guessing(entries, out):
    tries, everyone = defaultdict(list), defaultdict(list)
    for e in entries:
        if e.method == "POST" and LOGIN.search(e.path):
            tries[e.client, e.path].append(e)
            everyone[e.path].append(e)
    fix = "계정과 주소마다 시도 횟수를 제한하고, 2단계 인증을 켭니다."
    loud = set()
    for (client, path), group in tries.items():
        if not burst([(e.ts, e.no) for e in group], BRUTE_COUNT):
            continue
        loud.add(client)
        usual = Counter(e.status for e in group).most_common(1)[0][0]
        # 실패만 되풀이하다가 응답이 이동(3xx)이나 성공으로 바뀌면 맞힌 것일 수 있다.
        hit = next((e for e in group if e.status != usual and e.status in (200, 204, 301, 302, 303)
                    and (usual >= 400 or e.status >= 300)), None)
        limited = any(e.status == 429 for e in group)
        for e in [*([hit] if hit else []), *group]:
            out.add(("brute", client, path), e.no, evidence(e), severity="높음", title="비밀번호 대입 공격", where=f"POST {clean(path, 100)}",
                    why=f"한 주소가 로그인을 {len(group)}번 시도했습니다." + (
                        f" {hit.no}행에서 응답이 {usual}에서 {hit.status}로 바뀌어, 비밀번호를 맞혔을 수 있습니다." if hit else ""),
                    fix=("로그인된 계정을 찾아 비밀번호를 바꾸고 세션을 끊습니다. " if hit else "") + fix, filter="", actor=client,
                    verdict=VERDICTS[0] if hit else VERDICTS[2] if limited else VERDICTS[1], deep="brute")
    for path, group in everyone.items():
        quiet = [e for e in group if e.client not in loud]
        if len({e.client for e in quiet}) >= SPREAD_CLIENTS and burst([(e.ts, e.no) for e in quiet], SPREAD_COUNT):
            for e in quiet:
                out.add(("spread", path), e.no, f"{evidence(e)} ({e.client})", severity="중간", title="여러 주소로 나눈 비밀번호 대입 의심",
                        where=f"POST {clean(path, 100)}", why="주소마다 조금씩만 시도해 주소별 제한을 피하는 방식과 비슷합니다. 사용자가 몰린 것일 수도 있습니다.",
                        fix="주소뿐 아니라 계정마다도 시도 횟수를 제한합니다.", filter="", verdict=VERDICTS[1], deep="brute")


def find_stored(entries, out):
    """그림이나 스타일 파일처럼 생긴 주소가 로그인 화면으로 보내기도 하면, 진짜 파일이 아니라 회원의 화면이다."""
    pages = defaultdict(list)
    for e in entries:
        if e.method == "GET" and FILE_END.search(e.path) and e.status in (200, 302, 303, 401):
            pages[e.path].append(e)
    for path, group in pages.items():
        shown = [e for e in group if e.status == 200]
        if not shown or len(shown) == len(group):
            continue
        for e in group:
            out.add(("stored", path), e.no, f"{evidence(e)} ({e.client})", severity="중간", title="파일처럼 꾸민 주소로 회원의 화면을 엶", where=clean(path, 100),
                    why=f"끝은 파일 이름인데 로그인 화면으로 보낼 때가 있습니다. 중간의 서버가 이 화면을 파일로 여겨 저장하면, 로그인하지 않은 사람도 볼 수 있습니다. {len({e.client for e in shown})}개 주소가 내용을 받았습니다.",
                    fix="앱이 모르는 주소에 404로 답하게 하고, 캐시는 파일만 있는 폴더에만 켭니다.", filter="", verdict=VERDICTS[1], deep="cachetrick")


def find_inner(entries, out):
    for e in entries:
        for name, value in e.params[:20]:
            if not (ip := inner_address(value)):
                continue
            opened = e.status == 200
            out.add(("inner", e.client, e.path, opened), e.no, evidence(e), severity="높음" if opened else "중간", title="서버에게 내부 주소를 열어 보게 함" if opened else "서버에게 내부 주소를 열게 하려다 막힘", where=f"{clean(e.path, 100)}의 {clean(name, 40)}",
                    why=f"값이 {ip}을 가리킵니다. 서버만 닿을 수 있는 곳입니다." + (" 200으로 답해, 내부의 내용을 보여 줬을 수 있습니다." if opened else ""),
                    fix="서버가 접속하기 전에 이름을 IP로 풀어 공개된 주소인지 확인하고, 리다이렉트를 따라가지 않습니다.", filter="", actor=e.client, verdict=VERDICTS[1] if opened else VERDICTS[2], deep="ssrf")


def find_letters(entries, out):
    """LDAP 검색식을 바꾸는 요청, 그리고 있음과 없음만 보고 한 글자씩 맞히는 요청."""
    ldap, sql = defaultdict(list), defaultdict(list)
    for e in entries:
        for name, value in e.params[:20]:
            if LDAP.search(value[:2000]):
                item = out.add(("ldap", e.client, e.path), e.no, evidence(e), severity="높음", title="LDAP 인젝션 시도", where=f"{clean(e.path, 100)}의 {clean(name, 40)}",
                               why="괄호로 검색 조건을 끊고 새 조건을 붙인 요청입니다. 화면에 보여 주지 않는 항목도 조건으로는 물어볼 수 있습니다.",
                               fix="입력값의 `( ) * \\`를 이스케이프한 뒤 검색 조건에 넣습니다.", filter="", actor=e.client, verdict=judge(e.status), deep="ldap",
                               bad='f"(&(objectClass=person)(uid={uid}))"', good='f"(&(objectClass=person)(uid={escape_filter_chars(uid)}))"')
                item.verdict = urgent(item.verdict, judge(e.status))
                if guess := LDAP_GUESS.search(value[:2000]):
                    ldap[e.client, e.path, guess[1]].append((e, len(guess[2])))
            elif SQL_GUESS.search(value[:2000]):
                sql[e.client, e.path].append(e)
    for (client, path, asked), group in ldap.items():
        right = [size for e, size in group if e.status < 300]
        if len(group) < LETTERS or not right or len(right) == len(group):
            continue
        for e, _size in group:
            out.add(("letters", client, path, asked), e.no, evidence(e), severity="높음", title="있음과 없음만 보고 한 글자씩 알아냄", where=f"{clean(path, 100)} ({clean(asked, 40)})",
                    why=f"`{clean(asked, 40)}`의 앞부분을 조금씩 바꿔 {len(group)}번 물었고, 그 가운데 {len(right)}번은 있다고 답했습니다. 맞힌 앞부분은 가장 길 때 {max(right)}글자입니다. 그만큼은 새어 나갔다고 보세요.",
                    fix="입력값을 이스케이프해 새 조건을 붙이지 못하게 합니다. 새어 나간 항목이 비밀번호나 본인 확인에 쓰인다면 바꿉니다.", filter="", actor=client, verdict=VERDICTS[1], deep="ldap")
    for (client, path), group in sql.items():
        if len(group) < LETTERS:
            continue
        for e in group:
            out.add(("letters", client, path), e.no, evidence(e), severity="높음", title="SQL로 한 글자씩 물어봄", where=clean(path, 100),
                    why=f"글자 하나를 잘라 비교하는 함수가 든 요청이 {len(group)}번 있습니다. 오류나 내용이 보이지 않아도, 응답이 달라지는 것만으로 비밀번호 같은 값을 알아낼 수 있습니다.",
                    fix="SQL에 값을 이어 붙이지 말고 자리표시(`?`)로 넘깁니다.", filter="", actor=client, verdict=VERDICTS[1], deep="blind",
                    bad="query(f\"SELECT id FROM users WHERE id = '{user_id}'\")", good='query("SELECT id FROM users WHERE id = ?", (user_id,))')


ONE_TIME = re.compile(r"token|code|key|otp|invite|coupon|ticket|^sig", re.I)
ONE_TIME_PATH = re.compile(r"(.{0,200}/(?:reset|verify|confirm|invites?|activate|unsubscribe|magic|share)[\w-]{0,30})/([\w.~-]{4,200})", re.I)


def find_tries(entries, out):
    """재설정 링크나 초대 번호처럼 한 번 쓰는 값을 바꿔 가며 넣어 본 요청."""
    tried = defaultdict(list)
    for e in entries:
        if (m := ONE_TIME_PATH.fullmatch(e.path)):
            tried[e.client, m[1], "주소의 끝"].append((e, m[2]))
        for name, value in e.params[:20]:
            if value and (TOKEN_FIELD.search(name) or ONE_TIME.search(name)):
                tried[e.client, e.path, name].append((e, value))
    for (client, path, name), rows in tried.items():
        wrong = [(e.ts, value) for e, value in rows if e.status in (400, 401, 403, 404, 410, 422)]
        if not burst(wrong, TRY_COUNT):
            continue
        bad = {value for _ts, value in wrong}
        right = [e for e, value in rows if e.status < 400 and value not in bad]
        for e, _value in rows:
            out.add(("tries", client, path, name), e.no, evidence(e), severity="높음", title="토큰을 바꿔 가며 맞혀 봄", where=f"{clean(path, 100)}의 {clean(name, 40)}",
                    why=f"서로 다른 값 {len(bad):,}개가 거절됐습니다." + (f" 그리고 {right[0].no}행에서 {right[0].status}으로 답했으니, 그 값은 맞았을 가능성이 큽니다. 그 뒤에 비밀번호가 바뀌었는지 보세요." if right else " 맞은 것으로 보이는 응답은 없습니다."),
                    fix="틀린 값이 몇 번 나오면 그 주소를 잠시 막고, 값은 보안용 난수로 길게 만들어 짧은 시간 뒤에 끝나게 합니다. 만들어 둔 값을 '무작위 값 살펴보기'에 넣어 짐작할 수 있는지 확인하세요.",
                    filter="", actor=client, verdict=VERDICTS[0] if right else VERDICTS[2], deep="predictid")


HOOK_PATH = re.compile(r"web-?hooks?(?:/|$)|/ipn(?:/|$)|/(?:pay(?:ment)?s?|toss|stripe|portone|iamport|paypal)/(?:notify|notification|callback)(?:/|$)", re.I)


def find_fake_hooks(entries, out):
    """웹훅은 다른 회사의 서버가 부른다. 같은 주소가 화면도 보고 주문도 했다면 그 회사가 아니다."""
    calls, others = defaultdict(list), defaultdict(set)
    for e in entries:
        if not HOOK_PATH.search(e.path):
            others[e.client].add(e.path)
        elif e.method == "POST":
            calls[e.client].append(e)
    for client, group in calls.items():
        if len(others[client]) < 2 or ipaddress.ip_address(client).is_loopback or len(others) == 1:  # 앞단 서버의 주소만 남은 기록이면 구별할 수 없다
            continue
        passed = [e for e in group if e.status < 300]
        for e in group:
            out.add(("fakehook", client), e.no, evidence(e), severity="높음" if passed else "중간", title="방문자가 결제 회사인 척 알림을 보냄" if passed else "방문자가 알림을 받는 주소를 두드림", where=f"POST {clean(e.path, 100)}",
                    why=f"다른 회사의 서버만 부르는 주소인데, 화면을 보고 다닌 방문자가 {len(group)}번 불렀습니다." + (f" {len(passed)}번은 오류 없이 끝나, 하지 않은 결제가 끝난 것으로 적혔을 수 있습니다. 정산 목록과 맞춰 보세요." if passed else " 모두 거절되었습니다."),
                    fix="알림의 서명을 본문의 원래 글자 그대로 확인하고, 주문 번호로 그 회사에 되물어 금액과 상태를 봅니다.", filter="", actor=client, verdict=VERDICTS[1] if passed else VERDICTS[2], deep="jwt",
                    bad="event = request.get_json()", good='if not hmac.compare_digest(made, request.headers.get("X-Signature", "")):\n    abort(400)')


ONE_VALUE = re.compile(r"to|from|receiver|recipient|payee|amount|price|total|point|points|qty|quantity|count|hours|role|coupon|(?:user|account|member|order|owner)(?:_?(?:id|no))?|uid", re.I)


def find_doubles(entries, out):
    """하나만 와야 할 값이 서로 다르게 두 번 온 요청. 앞뒤의 프로그램이 다른 값을 고르는지 두드려 보는 것일 수 있다."""
    for e in entries:
        values = defaultdict(list)
        for name, value in e.params:
            if ONE_VALUE.fullmatch(name):
                values[name.lower()].append(value)
        if not any(len(set(v)) > 1 for v in values.values()):
            continue
        passed = e.status < 400
        out.add(("doubles", e.client, passed), e.no, evidence(e), severity="중간" if passed else "낮음", title="하나만 와야 할 값이 다르게 두 번 옴", where=f"{e.method} {clean(e.path, 100)}",
                why="같은 이름이 두 번 오면 Flask와 Go는 첫 번째를, PHP는 마지막을 고릅니다. 앞의 프로그램이 확인한 값과 뒤의 프로그램이 쓴 값이 다를 수 있습니다." + (" 오류 없이 끝났으니, 실제로 처리된 값을 뒤쪽의 기록과 맞춰 보세요." if passed else " 모두 거절되었습니다."),
                fix="같은 이름이 두 번 오면 400으로 답하고, 뒤로는 확인을 마친 값으로 새로 만들어 보냅니다.", filter="", actor=e.client, verdict=VERDICTS[1] if passed else VERDICTS[2], deep="hpp",
                bad='requests.post(f"{PAY}?{request.query_string.decode()}")', good='if len(request.args.getlist("amount")) != 1:\n    abort(400)\nrequests.post(PAY, params={"to": to, "amount": amount})')


GET_CHANGE = re.compile(r"/(?:delete|remove|destroy|erase|purge|cancel)(?:[_-]?\w{1,30})?(?:\.\w{1,5})?(?:/|$)", re.I)
GET_CHANGE_ACTION = re.compile(r"^(?:action|act|do|cmd|op|mode|task)$", re.I)


def changing_get(e):
    """이름으로 보아 지우거나 취소하는 GET. 확인 화면(200)과 지운 뒤 돌려보낸 것(302, 303)을 기록만으로 가르려고 뒤의 것만 본다."""
    if e.method != "GET" or e.status not in (204, 302, 303):
        return False
    return bool(GET_CHANGE.search(e.path)) or any(GET_CHANGE_ACTION.search(k) and re.match(r"(?:delete|del|remove|destroy|cancel)", v, re.I) or re.fullmatch(r"(?:delete|del|remove)(?:_?id)?", k, re.I) and v for k, v in e.params)


def find_get_changes(entries, out):
    """지우는 주소를 GET으로 만들면, 링크를 모두 여는 프로그램과 다른 글의 그림이 대신 누른다."""
    by_client = defaultdict(list)
    for e in entries:
        by_client[e.client].append(e)
    fix = "지우는 일은 POST로 바꾸고 CSRF 토큰을 확인합니다. GET 주소에서는 확인 화면만 보여 줍니다. 지워진 것이 있는지 백업과 견줘 보세요."
    good = '@app.post("/admin/posts/<int:number>/delete")  # CSRF 토큰도 함께 확인한다'
    for client, group in by_client.items():
        hits = [(n, e) for n, e in enumerate(group) if changing_get(e)]
        if not hits:
            continue
        # 로그인 화면으로 돌려보낸 것이면 아무 일도 없었다
        hits = [(n, e) for n, e in hits if not any(x.ts - e.ts <= 3 and x.method == "GET" and re.search(r"/(?:log-?in|sign-?in|auth)\b", x.path, re.I) for x in group[n + 1:n + 4])]
        targets = [(e.ts, e.url) for _n, e in hits]
        if burst(targets, 10):
            for _n, e in hits:
                out.add(("getsweep", client), e.no, evidence(e), severity="높음", title="지우는 주소를 GET으로 잇달아 엶", where=clean(re.sub(r"\d+", "{번호}", e.path), 100),
                        why=f"짧은 시간에 {len({u for _t, u in targets})}개를 열었습니다. 사람이 하나씩 눌러 지운 것보다, 화면의 링크를 모두 여는 프로그램(링크 검사, 검색 로봇, 미리 읽기)이 로그인한 채로 지나갔을 때의 모양입니다. 정말 지워졌는지는 응답만으로는 알 수 없음.",
                        fix=fix, filter="", actor=client, verdict=VERDICTS[1], deep="csrf", bad='@app.get("/admin/posts/<int:number>/delete")', good=good)
            continue
        for n, e in hits:
            page = urllib.parse.urlsplit(e.referer).path if e.referer.startswith("http") else ""
            opened = next((x for x in reversed(group[max(0, n - 30):n]) if page and x.path == decode(page, plus=False) and x.method == "GET" and x.status == 200), None)
            # 글을 연 지 1초 안에 나간 요청은 사람이 누른 것이 아니라 그 글에 든 그림이 부른 것이다
            if opened and e.ts - opened.ts <= 1:
                out.add(("getimage", client, page), e.no, evidence(e), severity="높음", title="글을 열자마자 지우는 주소가 저절로 열림", where=clean(page, 100),
                        why=f"{opened.no}행에서 이 글을 연 지 1초 안에 같은 브라우저가 지우는 주소를 열었습니다. 글에 그림이나 링크 미리 읽기로 그 주소를 넣어 두면 이렇게 됩니다. 글과 댓글의 내용에 이 주소가 있는지 보세요. 연 사람은 모르고 한 일일 수 있습니다.",
                        fix=fix, filter="", actor=client, verdict=VERDICTS[1], deep="csrf", bad='<img src="/admin/posts/57/delete">', good=good)


def find_sweeps(entries, out):
    by_client = defaultdict(list)
    for e in entries:
        by_client[e.client].append(e)
    for client, group in by_client.items():
        missing = [e for e in group if e.status in (403, 404)]
        if burst([(e.ts, e.path) for e in missing], SWEEP_COUNT):
            for e in missing:
                out.add(("sweep", client), e.no, evidence(e), severity="중간", title="숨은 페이지 찾기", where="여러 주소",
                        why=f"없는 주소 {len({e.path for e in missing})}개를 짧은 시간에 찾아봤습니다.",
                        fix="같은 주소의 요청 가운데 200으로 답한 것을 확인하고, 관리 페이지는 로그인과 접속 주소로 막습니다.",
                        filter="", actor=client, verdict=VERDICTS[2], deep="access")
        numbers = defaultdict(list)
        for e in group:
            if e.status == 200:
                shape = re.sub(r"/\d{1,12}(?=/|$)", "/{번호}", e.path)
                found = re.findall(r"/(\d{1,12})(?=/|$)", e.path)
                if found:
                    numbers[shape].append((e.ts, found[-1], e))
                for name, value in e.params:
                    if value.isdecimal() and len(value) <= 12 and not re.search(r"page|offset|limit|size|^p$|^_$|time|^v$", name, re.I):
                        numbers[f"{e.path}?{name}={{번호}}"].append((e.ts, value, e))
        for shape, rows in numbers.items():
            if burst([(ts, value) for ts, value, _e in rows], ID_COUNT):
                for _ts, _value, e in rows:
                    out.add(("ids", client, shape), e.no, evidence(e), severity="중간", title="번호를 바꿔 가며 자료를 훑음", where=clean(shape, 100),
                            why=f"번호 {len({v for _t, v, _e in rows})}개를 짧은 시간에 열었습니다. 남의 자료를 모으는 것일 수 있습니다. 검색 로봇도 이렇게 보입니다.",
                            fix="그 자료가 요청한 사람의 것인지 서버에서 확인합니다.", filter="", actor=client, verdict=VERDICTS[1], deep="access")
        together = defaultdict(list)
        for e in group:
            if e.method == "POST" and ONCE.search(e.path):
                together[e.path, int(e.ts)].append(e)
        for (path, _second), rows in together.items():
            passed = sum(200 <= e.status < 400 for e in rows)
            if len(rows) >= SAME_COUNT and passed > 1:
                for e in rows:
                    out.add(("race", client, path), e.no, evidence(e), severity="중간", title="같은 순간에 같은 기능을 여러 번 부름", where=f"POST {clean(path, 100)}",
                            why=f"같은 초에 {len(rows)}번 불렀고 {passed}번이 오류 없이 끝났습니다. 한 번만 되어야 하는 쿠폰, 출금, 투표가 여러 번 된 것일 수 있습니다.",
                            fix="그 시각의 장부에서 같은 사람의 줄이 겹치는지 보고, 확인과 바꾸기를 SQL 한 문장으로 합칩니다.", filter="", actor=client, verdict=VERDICTS[1], deep="race")
        if len(group) >= FLOOD_COUNT and burst([(e.ts, e.no) for e in group], FLOOD_COUNT, FLOOD_SECONDS):
            for e in group:
                out.add(("flood", client), e.no, evidence(e), severity="중간", title="요청을 한꺼번에 퍼부음", where="여러 주소",
                        why=f"{FLOOD_SECONDS}초 안에 {FLOOD_COUNT}번 넘게 요청했습니다. 서버를 느리게 만들거나 자동으로 긁어 가는 것일 수 있습니다.",
                        fix="주소마다 요청 수를 제한합니다(nginx `limit_req`).", filter="", actor=client, verdict=VERDICTS[1])


def block_rules(findings) -> list[tuple[str, str]]:
    """공격한 주소를 막는 설정. 보여 주기만 하고 적용하지 않는다."""
    found = []
    for f in findings:
        if f.actor and f.severity != "낮음" and f.actor not in found:
            address = ipaddress.ip_address(f.actor)
            if not address.is_loopback:
                found.append(f.actor)
    found = found[:50]
    if not found:
        return []
    return [("nginx (server 블록 안)", "\n".join(f"deny {a};" for a in found)),
            ("Windows 방화벽 (관리자 PowerShell)", "\n".join(windows(found))), ("리눅스 nftables", "\n".join(nftables(found)))]


def analyze_log(text: str, name: str = "접속 기록") -> LogReport:
    text = unwrap(text, web_rows)
    reader = Reader()
    entries, skipped, zone, truncated = [], 0, timezone.utc, len(text) > MAX_LOG
    for no, row in enumerate(text[:MAX_LOG].splitlines(), 1):
        if no > MAX_LINES:
            truncated = True
            break
        try:
            found = reader.read(row)
            if not found:
                continue
            ipaddress.ip_address(found[2])
        except ValueError:
            skipped += 1
            continue
        zone = found[1]
        entries.append(to_entry(no, found, reader.who, reader.action))
    if not entries:
        raise ValueError("접속 기록으로 읽을 수 있는 줄이 없습니다. nginx, Apache, IIS, AWS(S3, CloudFront, ALB)의 기본 형식 기록을 넣어 주세요.")
    # 요청이 끝난 순서로 적히므로 시각이 조금씩 뒤섞인다.
    entries.sort(key=lambda e: e.ts)
    out = Findings()
    for find in (find_strings, find_exposed, find_storage, find_guessing, find_sweeps, find_stored, find_inner, find_letters, find_fake_hooks, find_tries, find_get_changes, find_doubles):
        find(entries, out)
    findings = sorted(out.sorted(), key=lambda f: (
        SEVERITY_ORDER.index(f.severity), VERDICTS.index(f.verdict) if f.verdict else 1))
    asked, failed = Counter(e.client for e in entries), Counter(e.client for e in entries if e.status >= 400)
    blamed = Counter(f.actor for f in findings if f.actor)
    order = sorted(asked, key=lambda ip: (-blamed[ip], -asked[ip]))[:20]
    kinds = Counter(f"{e.status // 100}xx" for e in entries)
    return LogReport(name, len(entries), skipped, truncated, entries[0].ts, entries[-1].ts, zone, findings,
                     [(ip, asked[ip], failed[ip], blamed[ip]) for ip in order], sorted(kinds.items()), [] if all(e.action for e in entries) else block_rules(findings), entries)


def line_list(numbers) -> str:
    shown = ", ".join(map(str, sorted(numbers)[:8]))
    return f"{shown} 외 {len(numbers) - 8}개" if len(numbers) > 8 else shown


def as_text(report) -> str:
    lines = [f"접속 기록 분석 보고서: {report.name}", f"요청 {report.total}개, {report.period}",
             "발견: " + ", ".join(f"{name} {count}" for name, count in report.counts), ""]
    if report.skipped:
        lines += [f"읽지 못한 줄 {report.skipped}개는 건너뛰었습니다.", ""]
    if report.truncated:
        lines += ["기록이 커서 앞부분만 분석했습니다.", ""]
    for number, f in enumerate(report.findings, 1):
        lines += [f"{number}. [{f.severity}] {f.title}" + (f" - {f.verdict}" if f.verdict else ""), f"   위치: {f.where}",
                  *([f"   주소: {f.actor}"] if f.actor else []), f"   줄: {line_list(f.frames)}",
                  *(f"   근거: {text}" for text in f.evidence), f"   이유: {f.why}", f"   막는 법: {f.fix}", ""]
    if not report.findings:
        lines += ["공격 흔적을 찾지 못했습니다. 접속 기록에는 POST 본문이 없으므로 안전하다는 보증은 아닙니다.", ""]
    for title, rule in report.rules:
        lines += [f"[{title}]", rule, ""]
    return "\n".join(lines) + "\n"


def sample_log() -> str:
    """연습용 가짜 기록. 주소는 문서용으로 비워 둔 대역만 쓴다."""
    rows, start = [], datetime(2026, 3, 2, 9, 0, 0, tzinfo=timezone(timedelta(hours=9)))
    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0"

    def add(second, ip, target, status, method="GET", agent=browser, size=1200):
        stamp = (start + timedelta(seconds=second)).strftime("%d/Mar/%Y:%H:%M:%S +0900")
        rows.append((second, f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size} "-" "{agent}"'))

    for n in range(40):
        add(n * 15, f"198.51.100.{10 + n % 6}", ("/", "/products?page=2", "/static/style.css", "/search?q=keyboard")[n % 4], 200)
    for n, word in enumerate("admin backup test old dev .env phpmyadmin wp-login.php config.php api shop.sql console status private "
                             "secret upload tmp logs db manage users root web panel".split()):
        add(60 + n, "203.0.113.7", f"/{word}", 200 if word == ".env" else 404, agent="gobuster/3.6")
    for n in range(14):
        add(120 + n * 2, "203.0.113.7", "/login", 302 if n == 13 else 401, "POST")
    add(200, "203.0.113.50", "/products?id=1%27%20OR%201%3D1%20--%20", 500, agent="sqlmap/1.8")
    add(203, "203.0.113.50", "/products?id=1%27+UNION+SELECT+name,password+FROM+users--+", 200, agent="sqlmap/1.8")
    add(210, "203.0.113.50", "/search?q=%253Cscript%253Ealert(1)%253C%2Fscript%253E", 200)
    add(215, "203.0.113.50", "/files?name=..%2F..%2Fetc%2Fpasswd", 403)
    for n in range(25):
        add(300 + n, "203.0.113.90", f"/orders/{1001 + n}", 200)
    add(400, "198.51.100.12", "/reset?token=9f8e7d6c5b4a", 200)
    return "\n".join(row for _s, row in sorted(rows, key=lambda r: r[0])) + "\n"


def unpack(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as file:
                data = file.read(MAX_LOG + 1)  # 압축 폭탄 대비
        except (OSError, EOFError) as exc:
            raise ValueError("압축을 풀지 못했습니다.") from exc
    return data.decode("utf-8-sig", "replace")


def register(app):
    @app.route("/logs/file", methods=["GET", "POST"])
    def log_checker():
        report = error = None
        if request.method == "POST":
            upload = request.files.get("file")
            try:
                if request.form.get("sample"):
                    report = analyze_log(sample_log(), "연습용 기록")
                elif upload and upload.filename:
                    report = analyze_log(unpack(upload.read()), clean(upload.filename, 100))
                elif request.form.get("text", "").strip():
                    report = analyze_log(request.form["text"], "붙여 넣은 기록")
                else:
                    error = "분석할 기록 파일을 고르거나 내용을 붙여 넣어 주세요."
            except ValueError as exc:
                error = str(exc)
        if report and request.form.get("format") == "txt":
            return Response(as_text(report), content_type="text/plain; charset=utf-8", headers={
                "Content-Disposition": "attachment; filename=log-report.txt"})
        return render_template("log_check.html", report=report, error=error, topics=TOPICS, line_list=line_list, verdicts=VERDICTS)

    @app.get("/logs/sample-access.log")
    def sample_access_log():
        return Response(sample_log(), content_type="text/plain; charset=utf-8", headers={
            "Content-Disposition": "attachment; filename=sample-access.log"})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.log_check", description="웹 서버 접속 기록 분석")
    parser.add_argument("file", help="nginx, Apache, IIS, AWS의 접속 기록(.gz도 됩니다)")
    parser.add_argument("--out", help="보고서를 저장할 텍스트 파일")
    args = parser.parse_args(argv)
    try:
        with open(args.file, "rb") as file:
            report = analyze_log(unpack(file.read(MAX_LOG + 1)), Path(args.file).name)
    except (OSError, ValueError) as exc:
        print(f"분석하지 못했습니다: {exc}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).write_text(as_text(report), encoding="utf-8")
        print(f"보고서를 저장했습니다: {args.out}")
    else:
        sys.stdout.reconfigure(errors="replace")  # 한글 Windows 콘솔에 없는 글자 대비
        print(as_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
