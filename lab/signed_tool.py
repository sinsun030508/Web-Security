"""서명한 주소 살펴보기: 클라우드 저장소의 파일을 잠깐 열어 주는 링크가 무엇을, 누구에게, 언제까지 여는지와 끊는 법을 알려 준다.

주소에 접속하지 않는다. 서명은 결과에 보여 주지 않고, 넣은 글은 저장하지 않는다.
"""

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import render_template, request

from lab.key_tool import letters
from lab.pcap_base import SEVERITY_ORDER
from lab.pdf_tool import safe
from lab.sent import sent_text
from lab.signed_read import HARM, MARK, read_links, read_post
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = SEVERITY_ORDER[:3]
DAY, SHOW = 86400, 8
KOREA = timezone(timedelta(hours=9))
NAMES = {"s3": "Amazon S3(또는 S3와 같은 방식)", "gcs": "구글 클라우드 저장소", "azure": "Azure 저장소(SAS)", "cloudfront": "CloudFront", "firebase": "Firebase 저장소", "supabase": "Supabase 저장소", "oss": "알리바바 OSS", "post": "바로 올리기 허락(POST 폼)"}
CUT = {
    "s3": ["그 파일 하나만 막으려면 파일을 지우거나 다른 이름으로 옮깁니다. 주소는 파일의 이름에 묶여 있습니다.", "서명에 쓴 액세스 키를 끄면 그 키로 만든 **모든** 링크가 끊깁니다. 다른 프로그램도 그 키를 쓰는지 먼저 봅니다.", "임시 키(`ASIA`로 시작)라면 IAM 역할의 '활성 세션 취소'로 끊습니다.", "버킷 정책에 `s3:signatureAge` 조건을 넣으면, 만든 지 오래된 서명을 한꺼번에 거절합니다."],
    "gcs": ["파일을 지우거나 다른 이름으로 옮깁니다.", "서명한 서비스 계정의 열쇠를 지우거나, 그 계정에서 버킷 권한을 뺍니다. 그 계정이 만든 링크가 모두 끊깁니다."],
    "azure": ["계정 열쇠로 서명했고 저장된 정책(`si`)이 없으면, 링크 하나만 끊을 수 없습니다. **계정 열쇠를 다시 만들어야** 하고, 그 열쇠로 만든 링크가 모두 끊깁니다.", "저장된 정책에 묶여 있으면 컨테이너에서 그 정책을 지웁니다.", "사용자 위임 열쇠로 서명했으면 그 저장소의 사용자 위임 열쇠를 취소합니다.", "급하면 파일을 다른 컨테이너로 옮깁니다."],
    "cloudfront": ["신뢰하는 키 그룹에서 그 공개 키를 뺍니다. 그 키로 만든 링크가 모두 끊깁니다.", "파일을 다른 이름으로 옮기고 캐시를 비웁니다."],
    "firebase": ["Firebase 콘솔의 Storage에서 그 파일의 액세스 토큰을 취소합니다. 보안 규칙을 바꾸어도 이미 나간 링크는 끊기지 않습니다."],
    "supabase": ["파일을 지우거나 다른 이름으로 옮깁니다.", "서명에 쓰는 열쇠를 바꾸면 모든 링크가 끊깁니다. 로그인도 함께 끊길 수 있으니 문서를 먼저 봅니다."],
    "oss": ["파일을 옮기거나, 서명한 AccessKey를 끕니다."],
    "post": ["서명한 열쇠를 끕니다. 기한이 짧다면 끝나기를 기다리는 편이 낫습니다."],
}


@dataclass
class Looked:
    findings: list
    rows: list  # (저장소, 무엇, 할 수 있는 일, 언제까지, 누구나)
    cuts: list  # (저장소, 끊는 법들)
    notes: list = field(default_factory=list)


def span(seconds):
    for size, name in ((365 * DAY, "년"), (DAY, "일"), (3600, "시간"), (60, "분")):
        if seconds >= size:
            return f"{int(seconds // size):,}{name}"
    return "1분도 안 되는 시간"


def where(link):
    """주소에서 비밀 값을 뺀 것."""
    if link.kind == "post":
        return safe(f"{link.place or '(버킷 모름)'}: {link.scope.replace('`', '')}", 160)
    name = link.key or "*"
    return safe(f"{link.host}  {link.place + '/' if link.kind != 'cloudfront' and link.place else ''}{name}", 200)


def ends(link, now):
    if link.until is None:
        return f"주소에 없음. 저장된 정책 '{safe(link.policy, 40)}'에 있음" if link.policy else "끝나지 않음" if link.kind == "firebase" else "적혀 있지 않음"
    try:
        when = datetime.fromtimestamp(link.until, KOREA)
    except (ValueError, OverflowError, OSError):
        return "읽을 수 없는 날짜"
    left = link.until - now
    return f"{when:%Y-%m-%d %H:%M} ({'끝남' if left <= 0 else span(left) + ' 남음'})"


def look_signed(text, now=None) -> Looked:
    now = now or datetime.now(timezone.utc).timestamp()
    if not text.strip():
        raise ValueError("주소나 주소가 든 글을 붙여 넣어 주세요.")
    links = read_links(text)
    if not links:
        raise ValueError("서명한 주소를 찾지 못했습니다. 물음표 뒤까지 모두 넣었는지 보세요. `X-Amz-Signature`, `X-Goog-Signature`, `sig`, `Key-Pair-Id` 같은 칸이 있어야 합니다.")
    live = [k for k in links if k.until is None or k.until > now]
    out = []

    def add(severity, title, test, why, fix, told=where):
        rows = list(dict.fromkeys(told(k) for k in live if test(k)))
        if rows:
            out.append(Finding(severity, title, rows[:SHOW] + ([f"밖에 {len(rows) - SHOW}개"] if len(rows) > SHOW else []), why, fix))

    def lasts(link):
        return link.until - now if link.until is not None else 0

    def whole(link):
        return link.scope in ("저장소 계정 전체", "컨테이너 전체", "폴더 전체", "공유 폴더 전체", "버킷의 목록", "무늬에 맞는 모든 파일")

    add(HIGH, "파일 하나가 아니라 통째로 여는 주소", lambda k: whole(k) and k.kind != "cloudfront", "주소의 끝에 있는 파일 이름만 바꾸면 **다른 파일도** 열립니다. 서명이 파일이 아니라 컨테이너나 계정에 붙어 있기 때문입니다." + (" 목록 보기까지 있으면 이름을 짐작할 필요도 없습니다." if any("목록 보기" in k.allow for k in live) else ""),
        "내려받을 사람마다 그 파일 하나에만 서명합니다. Azure라면 `sr=b`, 읽기만 필요하면 `sp=r`입니다.", lambda k: f"{where(k)}  ({k.scope}, {', '.join(k.allow) or '권한은 정책에'})")
    add(MIDDLE, "여러 파일을 한 번에 여는 주소", lambda k: whole(k) and k.kind == "cloudfront", "무늬(`*`)에 맞는 파일이 모두 열립니다. 영상 조각처럼 일부러 그렇게 쓰기도 합니다. 다른 사람의 파일도 그 무늬에 드는지 보세요.", "사람마다 폴더를 나누고, 무늬를 그 폴더까지만 적습니다.")
    add(HIGH, "쓰거나 지울 수 있는 주소가 오래 열려 있음", lambda k: HARM & set(k.allow) and k.kind != "post" and (lasts(k) > DAY or whole(k) or k.until is None),
        "이 주소를 가진 사람은 로그인 없이 파일을 바꾸거나 지웁니다. 같은 이름으로 올리면 원래 파일이 덮입니다. 홈페이지가 읽는 파일이라면 방문자에게 악성 코드를 보낼 수도 있습니다.", "올리는 주소는 한 번 쓸 만큼(몇 분)만 열고, 읽는 주소와 따로 만듭니다.", lambda k: f"{where(k)}  ({', '.join(k.allow)})")
    add(HIGH, "일 년 넘게 열려 있는 주소", lambda k: lasts(k) > 365 * DAY, "사실상 공개한 파일입니다. 링크는 메일, 대화방, 방문 기록, 서버의 기록에 남아 있다가 언젠가 남의 눈에 띕니다. 그사이에 만든 사람이 회사를 떠나도 링크는 남습니다.", "내려받기를 누르는 순간에 서버가 권한을 확인하고, 몇 분짜리 주소를 새로 만들어 줍니다.", lambda k: f"{where(k)}  ({span(lasts(k))} 남음)")
    add(MIDDLE, "한 주 넘게 열려 있는 주소", lambda k: 7 * DAY < lasts(k) <= 365 * DAY, "주소를 가진 사람은 누구나, 몇 번이든 내려받습니다. 받을 사람이 한 번 받고 나면 남은 기간은 위험만 됩니다.", "필요한 만큼만 엽니다. 메일로 보내야 하면 우리 사이트의 주소를 보내고, 누를 때마다 짧은 주소로 넘깁니다.", lambda k: f"{where(k)}  ({span(lasts(k))} 남음)")
    add(MIDDLE, "끝나는 때가 없는 주소", lambda k: k.kind == "firebase", "`getDownloadURL()`이 준 주소는 스스로 끝나지 않고, 보안 규칙도 다시 보지 않습니다. 규칙은 **주소를 얻을 때**만 확인합니다. 회원을 내보내거나 규칙을 잠가도 이 주소는 그대로 열립니다.", "남에게 보이면 안 되는 파일은 로그인한 앱에서 `getBlob()`으로 받거나, 서버가 짧은 서명 주소를 만들어 줍니다. 이미 나간 것은 콘솔에서 토큰을 취소합니다.")
    add(MIDDLE, "올릴 파일의 크기를 정하지 않은 허락", lambda k: k.kind == "post" and k.limits.get("size") is None, "조건에 `content-length-range`가 없습니다. 이 폼을 받은 사람은 저장소가 받아 주는 가장 큰 파일을 몇 번이든 올립니다. 요금은 내가 냅니다.", "`[\"content-length-range\", 1, 5242880]`처럼 가장 큰 크기를 조건에 넣습니다.")
    add(MIDDLE, "아무 이름으로나 올릴 수 있는 허락", lambda k: k.kind == "post" and k.scope == "아무 이름이나", "파일 이름의 앞부분을 정하지 않아, 다른 회원의 파일이나 홈페이지의 파일을 덮어쓸 수 있습니다.", "서버가 지은 이름 하나로 정하거나, 회원마다 다른 앞부분(`uploads/8841/`)만 허락합니다.")
    add(LOW, "올릴 파일의 종류를 정하지 않은 허락", lambda k: k.kind == "post" and k.limits.get("content-type", ("starts-with", ""))[1] == "" and k.scope != "아무 이름이나", "`Content-Type` 조건이 없어 HTML 파일도 올라갑니다. 저장소의 주소로 열면 그 주소에서 스크립트가 돕니다.", "`Content-Type`을 정하고, 올린 파일은 홈페이지와 다른 도메인에서 `Content-Disposition: attachment`로 내보냅니다.")
    add(LOW, "HTTP로도 열리는 주소", lambda k: k.http, "암호화하지 않은 연결도 받습니다. 같은 와이파이의 사람이 주소를 통째로 보고 똑같이 내려받을 수 있습니다." + (" Azure는 `spr`을 적지 않으면 HTTP도 받습니다." if any(k.kind == "azure" and k.http for k in live) else ""), "Azure는 `spr=https`로 만들고, 다른 저장소는 `https://` 주소만 보냅니다.")
    rows = [(NAMES[k.kind], where(k), ", ".join(k.allow) or ("저장된 정책에 있음" if k.policy else "주소만으로는 알 수 없음"), ends(k, now), safe(f"{k.ip}에서만", 60) if k.ip else "주소를 가진 누구나") for k in links[:60]]
    notes = [n for n in dict.fromkeys(n for k in links for n in k.notes)]
    if any(k.temp and k.kind == "s3" for k in live):
        notes.append("임시 키로 서명한 S3 주소는, 그 키가 끝나면 적힌 때보다 **먼저** 끊깁니다. 키가 언제 끝나는지는 주소에 없습니다.")
    if any(not k.allow and not k.policy for k in links):
        notes.append("S3와 구글의 주소에는 읽기인지 올리기인지가 적혀 있지 않을 때가 많습니다. 서명 안에 섞여 있어 밖에서 알 수 없습니다.")
    if len(links) > 60:
        notes.append(f"표에는 {len(links)}개 가운데 앞의 60개만 적었습니다.")
    if not live:
        notes.append("모두 이미 끝난 주소입니다. 이 주소로는 아무것도 열리지 않습니다.")
    cuts = [(NAMES[kind], CUT[kind]) for kind in dict.fromkeys(k.kind for k in live)]
    return Looked(sorted(out, key=lambda f: SEVERITY_ORDER.index(f.severity)), rows, cuts, notes)


NOT_HERE = re.compile(r"<(?:html|head|body|div|script|a)\b|^\s{0,20}(?:def|import|from|const|let|var|function|public|curl|GET|POST|PUT|HTTP/\d)\b|\"\s?(?:GET|POST|PUT|HEAD) /", re.M | re.I)


def is_signed(text) -> bool:
    """서명한 주소 하나이거나, 그런 주소가 든 짧은 글."""
    if len(text) > 8000 or NOT_HERE.search(text):
        return False
    return bool(MARK.search(text) and read_links(text) or '"policy"' in text and read_post(text))


def azure_link(path, scope, allow, until, seed, more=""):
    return f"https://villagephotos.blob.core.windows.net/{path}?sv=2024-11-04&se={until}&sr={scope}&sp={allow}{more}&sig={letters(43, seed)}%3D"


def s3_link(key, start, seconds, seed, signer="AKIA"):
    return (f"https://village-docs.s3.ap-northeast-2.amazonaws.com/{key}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={signer}{letters(16, seed, 'ABCDEFGHJKLMNPQRSTUVWXYZ234567')}%2F{start[:8]}%2Fap-northeast-2%2Fs3%2Faws4_request"
            f"&X-Amz-Date={start}&X-Amz-Expires={seconds}&X-Amz-SignedHeaders=host&X-Amz-Signature={letters(64, seed + 1, '0123456789abcdef')}")


def post_form(conditions, until, seed):
    rule = {"expiration": until, "conditions": [{"bucket": "village-docs"}, *conditions]}
    return json.dumps({"url": "https://village-docs.s3.ap-northeast-2.amazonaws.com/", "fields": {"key": "uploads/${filename}", "policy": base64.b64encode(json.dumps(rule).encode()).decode(), "x-amz-signature": letters(64, seed, "0123456789abcdef")}}, indent=1)


def sample_signed(good=False) -> str:
    now = datetime.now(timezone.utc)
    day = "%Y-%m-%dT%H:%M:%SZ"
    if good:
        return f"내려받기 (10분 동안)\n{s3_link('reports/8841/2026-12.pdf', now.strftime('%Y%m%dT%H%M%SZ'), 600, 810)}\n\n사진 한 장\n{azure_link('albums/8841/1.jpg', 'b', 'r', (now + timedelta(minutes=10)).strftime(day), 812, '&spr=https')}\n"
    return "\n\n".join(("사진 내려받기\n" + azure_link("albums/8841/all.zip", "c", "rwdl", (now + timedelta(days=1200)).strftime(day), 801),
                        "계약서\n" + s3_link("contracts/2026-12.pdf", now.strftime("%Y%m%dT%H%M%SZ"), 604800, 803),
                        f"프로필 사진\nhttps://firebasestorage.googleapis.com/v0/b/village.appspot.com/o/members%2F8841.jpg?alt=media&token={letters(8, 805)}-{letters(4, 806)}",
                        "올리는 폼\n" + post_form([["starts-with", "$key", ""]], (now + timedelta(hours=1)).strftime(day), 807)))


def register(app):
    @app.route("/tools/signedurl", methods=["GET", "POST"])
    def signed_tool():
        looked, error, text = None, None, ""
        if request.method == "POST":
            sample = request.form.get("sample", "")
            text = sample_signed(sample == "good") if sample else sent_text()
            try:
                looked = look_signed(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("signed_tool.html", looked=looked, error=error)
