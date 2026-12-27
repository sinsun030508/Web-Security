"""XML과 SVG에 적힌 개체(entity)가 무엇을 하게 하는지 읽는다. 파일을 열거나 주소에 접속하지 않고, XML로 해석하지도 않는다."""

import re

from lab.pcap_base import clean

QUOTED = r"(?:\"([^\"]{0,2000})\"|'([^']{0,2000})')"
ENTITY = re.compile(rf"<!ENTITY\s{{1,50}}(%\s{{1,50}})?([\w:.-]{{1,80}})\s{{1,50}}(?:(SYSTEM|PUBLIC)\s{{1,50}})?{QUOTED}(?:\s{{1,50}}{QUOTED})?")
OUTSIDE = re.compile(rf"<!DOCTYPE\s{{1,50}}[\w:.-]{{1,80}}\s{{1,50}}(?:SYSTEM\s{{1,50}}|PUBLIC\s{{1,50}}(?:\"[^\"]{{0,300}}\"|'[^']{{0,300}}')\s{{1,50}}){QUOTED}")
INCLUDE = re.compile(rf"<(?:[\w-]{{1,20}}:)?include\s[^>]{{0,500}}?\bhref\s{{0,5}}=\s{{0,5}}{QUOTED}")
USED = re.compile(r"[&%]([\w:.-]{1,80});")
STANDARD = re.compile(r"https?://(?:www\.)?(?:w3\.org|java\.sun\.com|docbook\.org|apple\.com|xml\.apache\.org|hibernate\.(?:org|sourceforge\.net)|mybatis\.org|jenkins\.io)/", re.I)
WHY = "서버가 이 글을 읽으면서 개체를 풀면 일어나는 일입니다. 요즘 도구는 대개 꺼져 있지만, 설정 하나로 켜집니다."
FIX = "XML을 읽는 코드에서 DTD와 외부 개체를 끕니다. 파이썬은 `defusedxml`이나 `resolve_entities=False`, 자바는 `disallow-doctype-decl`입니다. `<!DOCTYPE`이 든 것은 받지 않아도 되는 곳이 많습니다."
HUGE = 1_000_000


def has_entities(text):
    return "<!ENTITY" in text[:2_000_000] and bool(re.match(r"\s{0,200}<", text[:300]))


def target(uri):
    low = uri.strip().lower()
    if low.startswith(("http://", "https://", "ftp://", "//")):
        return ("서버가 내부 주소에 접속하게 함" if re.match(r"\w{0,5}:?//(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|\[)", low) else "서버가 바깥 주소에 접속하게 함"), "ssrf"
    if low.startswith(("php:", "expect:", "jar:", "data:", "gopher:", "netdoc:")):
        return "서버가 특별한 주소를 열게 함", "xxe"
    return "서버의 파일을 읽게 함", "xxe"


def grown(values):
    """개체를 끝까지 풀었을 때 가장 긴 길이. 서로를 부르면 끝나지 않으므로 HUGE."""
    done = {}

    def size(name, above):
        if name in above:
            return HUGE
        if name not in done:
            value = values.get(name, "")
            inside = 0 if len(above) > 40 else sum(size(m[1], {*above, name}) for m in USED.finditer(value) if m[1] in values)
            done[name] = min(len(value) + inside, HUGE * 1000)
        return done[name]

    return max((size(name, frozenset()) for name in values), default=0)


def look_entities(text):
    """[(심각도, 제목, 근거, 까닭, 고치는 법, 심화 편)]"""
    text, out, values = text[:2_000_000], [], {}
    for n, m in enumerate(ENTITY.finditer(text)):
        if n >= 300:
            break
        first, second = m[4] if m[4] is not None else m[5] or "", m[6] if m[6] is not None else m[7]
        if not m[3]:
            values.setdefault(m[2], first)
            continue
        uri = second if m[3] == "PUBLIC" and second is not None else first
        title, deep = target(uri)
        used = f"&{m[2]};" in text or f"%{m[2]};" in text
        out.append(("높음", title, clean(f"{'%' if m[1] else '&'}{m[2]}; = {uri}", 200), WHY + ("" if used else " 다만 이 개체를 쓰는 곳은 찾지 못했습니다."), FIX, deep))
    for m in list(INCLUDE.finditer(text))[:50]:
        title, deep = target(m[1] or m[2] or "")
        out.append(("중간", title, clean(m[0] + "…", 200), "XInclude는 `<!DOCTYPE` 없이도 다른 파일을 끼워 넣습니다. " + WHY, "XInclude를 쓰지 않게 하고, 받은 XML의 짜임새를 정해 둔 모양과 견줍니다.", deep))
    if (m := OUTSIDE.search(text)) and not STANDARD.match(uri := m[1] or m[2] or ""):
        title, deep = target(uri)
        out.append(("중간", title, clean(m[0], 200), "정의를 바깥의 파일에서 읽어 오라고 적었습니다. 그 파일에 진짜 공격을 적어 두는 일이 많습니다. " + WHY, FIX, deep))
    if (size := grown(values)) >= HUGE:
        out.append(("높음", "풀면 엄청나게 커지는 XML", f"개체 {len(values)}개, 풀면 " + ("끝나지 않음" if size == HUGE else f"{size:,}글자 이상"), "개체가 다른 개체를 여러 번 부르고, 그것이 또 다른 개체를 부릅니다. 짧은 글이 서버의 메모리를 가득 채웁니다(Billion Laughs).", FIX, "xxe"))
    return out
