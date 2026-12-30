"""서명한 주소 읽기: 클라우드 저장소의 파일을 로그인 없이 잠깐 열어 주는 링크. 접속하지 않고 주소에 적힌 것만 읽는다.

읽는 법은 boto3, azure-storage-blob, google-cloud-storage, botocore의 CloudFront 서명이 진짜로 만든 주소와 견줘 맞췄다.
"""

import base64
import binascii
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_TEXT, MAX_LINKS = 2_000_000, 200
URL = re.compile(r"https?://[^\s\"'<>`\\]{8,6000}")
MARK = re.compile(r"(?i)[?&](?:X-Amz-Signature|X-Goog-Signature|sig|Signature|x-oss-signature|token)=")
AZURE = {"r": "읽기", "a": "덧붙이기", "c": "새로 만들기", "w": "쓰기", "d": "지우기", "x": "지난 판 지우기", "y": "완전히 지우기", "l": "목록 보기", "t": "꼬리표 바꾸기", "f": "꼬리표로 찾기", "m": "옮기기", "e": "실행과 속성 읽기", "i": "보존 기간 바꾸기", "u": "고치기", "p": "꺼내 처리하기", "o": "주인 바꾸기"}
HARM = {"덧붙이기", "새로 만들기", "쓰기", "지우기", "지난 판 지우기", "완전히 지우기", "옮기기", "보존 기간 바꾸기", "고치기", "꺼내 처리하기", "주인 바꾸기", "올리기"}


@dataclass
class Link:
    kind: str  # s3, gcs, azure, cloudfront, firebase, supabase, oss, post
    host: str
    place: str  # 버킷이나 컨테이너
    key: str  # 파일의 이름. 하나로 정해지지 않으면 빈 글
    allow: list  # 할 수 있는 일. 주소만으로 모르면 빈 목록
    since: float | None = None
    until: float | None = None  # None이면 주소에 끝나는 때가 없다
    scope: str = "파일 하나"
    signer: str = ""
    temp: bool = False  # 잠깐 쓰는 열쇠로 서명함
    ip: str = ""
    http: bool = False  # HTTP로도 열림
    policy: str = ""  # 저장된 정책의 이름(Azure)
    limits: dict = field(default_factory=dict)  # 올리기 허락(POST)의 조건
    notes: list = field(default_factory=list)


def stamp(text) -> float | None:
    """`20261227T070352Z`, `2026-12-27T07:03:52Z`, `2026-12-27`, 1798355032"""
    text = str(text or "").strip()
    if re.fullmatch(r"\d{9,11}", text):
        return float(text)
    if m := re.fullmatch(r"(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z", text):
        text = "{}-{}-{}T{}:{}:{}+00:00".format(*m.groups())
    text = re.sub(r"\.\d{1,9}(?=Z|[+-]|$)", "", text)
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, OverflowError):
        return None


def number(text):
    return int(text) if re.fullmatch(r"\d{1,10}", str(text or "")) else None


def plus(start, seconds):
    return start + seconds if start is not None and seconds is not None else None


def bucket(parts, tail):
    """버킷이 이름에 있거나(`버킷.s3.…`) 경로의 첫 칸에 있다."""
    host, path = parts.hostname or "", urllib.parse.unquote(parts.path.lstrip("/"))
    if m := re.match(tail, host):
        return m[1], path
    first, _, rest = path.partition("/")
    return first, rest


def read_s3(parts, q):
    place, key = bucket(parts, r"(.{1,255}?)\.(?:s3[.-](?:[\w.-]{1,60}\.)?amazonaws\.com(?:\.cn)?|r2\.cloudflarestorage\.com)$") if not re.match(r"[0-9a-f]{32}\.(?:\w{2,8}\.)?r2\.cloudflarestorage\.com$", parts.hostname or "") else bucket(parts, r"(?!)")
    if "x-amz-signature" in q:
        since = stamp(q.get("x-amz-date"))
        signer, until = q.get("x-amz-credential", "").split("/")[0], plus(since, number(q.get("x-amz-expires")))
    else:
        since, signer, until = None, q.get("awsaccesskeyid", ""), stamp(q.get("expires"))
    link = Link("s3", parts.hostname or "", place, key, [], since, until, signer=signer, temp="x-amz-security-token" in q or signer.startswith("ASIA"), http=parts.scheme == "http")
    if "x-amz-signature" not in q:
        link.notes.append("예전 방식(버전 2)의 서명이라 7일 제한이 없습니다.")
    what = q.get("x-id", "")
    if what in ("GetObject", "PutObject", "DeleteObject", "UploadPart"):
        link.allow = [{"GetObject": "읽기", "DeleteObject": "지우기"}.get(what, "올리기")]
    elif "partnumber" in q or re.search(r"content-type|content-length|x-amz-(?:acl|content-sha256|checksum|sdk-checksum)", " ".join([q.get("x-amz-signedheaders", ""), *q])):
        link.allow = ["올리기"]
    elif any(k.startswith("response-content") for k in q):
        link.allow = ["읽기"]
    elif not key:
        link.allow, link.scope = ["목록 보기"], "버킷의 목록"
    return link


def read_gcs(parts, q):
    place, key = bucket(parts, r"(.{1,255}?)\.storage\.googleapis\.com$")
    if "x-goog-signature" in q:
        since = stamp(q.get("x-goog-date"))
        signer, until = q.get("x-goog-credential", "").split("/")[0], plus(since, number(q.get("x-goog-expires")))
    else:
        since, signer, until = None, q.get("googleaccessid", ""), stamp(q.get("expires"))
    link = Link("gcs", parts.hostname or "", place, key, ["올리기"] if "content-type" in q.get("x-goog-signedheaders", "") else [], since, until, signer=signer, http=parts.scheme == "http")
    if "x-goog-signature" not in q:
        link.notes.append("예전 방식(버전 2)의 서명이라 7일 제한이 없습니다.")
    return link


def read_azure(parts, q):
    path = urllib.parse.unquote(parts.path.strip("/"))
    place, _, key = path.partition("/")
    whole, one = "srt" in q, q.get("sr", "")
    scope = "저장소 계정 전체" if whole else {"c": "컨테이너 전체", "d": "폴더 전체", "s": "공유 폴더 전체"}.get(one, "파일 하나")
    until, notes = stamp(q.get("se")), []
    end = stamp(q.get("ske"))
    if end is not None and (until is None or end < until):
        until = end
        notes.append("주소에 적힌 기한보다, 서명에 쓴 사용자 위임 열쇠가 먼저 끝납니다.")
    link = Link("azure", parts.hostname or "", place, key if scope == "파일 하나" else "", list(dict.fromkeys(AZURE[c] for c in q.get("sp", "") if c in AZURE)), stamp(q.get("st")), until, scope,
                "사용자 위임 열쇠" if "skoid" in q else "계정 열쇠", "skoid" in q, q.get("sip", "")[:80], "http" in q.get("spr", "https,http").split(","), q.get("si", "")[:80], notes=notes)
    return link


def plain(text) -> dict:
    """base64로 적은 JSON. CloudFront는 `+=/` 대신 `-_~`를 쓴다."""
    text = text.replace("-", "+").replace("_", "=").replace("~", "/")
    try:
        got = json.loads(base64.b64decode(text + "=" * (-len(text) % 4)))
    except (ValueError, binascii.Error, RecursionError):
        return {}
    return got if isinstance(got, dict) else {}


def inner(node, *names):
    for name in names:
        node = node[name] if isinstance(node, dict) and name in node else node[0].get(name) if isinstance(node, list) and node and isinstance(node[0], dict) else None
    return node


def read_front(parts, q):
    link = Link("cloudfront", parts.hostname or "", parts.hostname or "", urllib.parse.unquote(parts.path.lstrip("/")), ["읽기"], None, stamp(q.get("expires")), signer=q.get("key-pair-id", ""), http=parts.scheme == "http")
    if "policy" in q:
        rule = inner(plain(q["policy"]), "Statement")
        rule = rule[0] if isinstance(rule, list) and rule and isinstance(rule[0], dict) else {}
        link.until, link.since = stamp(inner(rule, "Condition", "DateLessThan", "AWS:EpochTime")), stamp(inner(rule, "Condition", "DateGreaterThan", "AWS:EpochTime"))
        link.ip = str(inner(rule, "Condition", "IpAddress", "AWS:SourceIp") or "")[:80]
        target = str(rule.get("Resource") or "")
        if "*" in target or "?" in target.split("?")[0]:
            link.scope = "무늬에 맞는 모든 파일"
            link.key = target[:300]
    return link


def read_firebase(parts, q):
    m = re.match(r"/v0/b/([^/]{1,255})/o/([^/]{1,2000})", parts.path)
    return Link("firebase", parts.hostname or "", m[1], urllib.parse.unquote(m[2]), ["읽기"], http=parts.scheme == "http") if m else None


def read_supabase(parts, q):
    m = re.match(r"/storage/v1/(?:object/(upload/)?|render/image/)sign/([^/]{1,255})/(.{1,2000})", parts.path)
    if not m:
        return None
    body = q["token"].split(".")
    told = plain(body[1].replace("_", "/")) if len(body) == 3 else {}
    return Link("supabase", parts.hostname or "", m[2], urllib.parse.unquote(m[3]), ["올리기" if m[1] else "읽기"], stamp(told.get("iat")), stamp(told.get("exp")), http=parts.scheme == "http")


def read_link(url) -> Link | None:
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port
    except ValueError:
        return None
    q = {}
    for name, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=None)[:200]:
        q.setdefault(name.lower(), value)
    if "x-amz-signature" in q or "awsaccesskeyid" in q and "signature" in q:
        return read_s3(parts, q)
    if "x-goog-signature" in q or "googleaccessid" in q and "signature" in q:
        return read_gcs(parts, q)
    if "sig" in q and "sv" in q and ({"sr", "srt", "sp", "si"} & set(q)):
        return read_azure(parts, q)
    if "key-pair-id" in q and "signature" in q:
        return read_front(parts, q)
    if "token" in q and parts.path.startswith("/v0/b/"):
        return read_firebase(parts, q)
    if "token" in q and "/storage/v1/" in parts.path:
        return read_supabase(parts, q)
    if "ossaccesskeyid" in q and "signature" in q:
        place, key = bucket(parts, r"(.{1,255}?)\.oss-[\w-]{1,40}\.aliyuncs\.com$")
        return Link("oss", parts.hostname or "", place, key, [], None, stamp(q.get("expires")), signer=q["ossaccesskeyid"], temp="security-token" in q, http=parts.scheme == "http")
    return None


POLICY = re.compile(r"(?<![A-Za-z0-9+/=_-])eyJ[A-Za-z0-9+/]{40,12000}={0,2}(?![A-Za-z0-9+/=_.-])")


def read_post(text) -> list:
    """브라우저가 저장소에 바로 올리게 하는 폼(presigned POST). 조건은 base64로 적은 policy에 있다."""
    out = []
    for m in list(POLICY.finditer(text))[:MAX_LINKS]:
        rule = plain(m[0])
        rows = rule.get("conditions")
        if not isinstance(rows, list):
            continue
        limits, place, signer = {}, "", ""
        for row in rows[:100]:
            if isinstance(row, dict):
                row = next((["eq", "$" + str(k), v] for k, v in row.items()), [])
            if not isinstance(row, list) or len(row) != 3:
                continue
            how, name, value = str(row[0]).lower(), str(row[1]).lstrip("$").lower(), row[2]
            if how == "content-length-range":
                limits["size"] = number(value)
            elif name == "bucket":
                place = str(value)
            elif name in ("x-amz-credential", "x-goog-credential", "awsaccesskeyid"):
                signer = str(value).split("/")[0]
            elif name in ("key", "content-type", "acl", "success_action_redirect"):
                limits[name] = (how, str(value)[:300])
        link = Link("post", "", place[:255], limits.get("key", ("", ""))[1], ["올리기"], None, stamp(rule.get("expiration")), signer=signer, limits=limits)
        how, key = limits.get("key", ("starts-with", ""))
        if how == "starts-with":
            link.scope = f"`{key}`로 시작하는 모든 이름" if key else "아무 이름이나"
        out.append(link)
    return out


def read_links(text) -> list:
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT]
    text = text.replace("&amp;", "&").replace("\\u0026", "&").replace("\\/", "/")
    links, seen = [], set()
    for m in URL.finditer(text):
        url = m[0].rstrip(").,;]}")
        if url in seen or not MARK.search(url):
            continue
        seen.add(url)
        link = read_link(url)
        if link:
            links.append(link)
        if len(links) >= MAX_LINKS:
            break
    return links + read_post(text)
