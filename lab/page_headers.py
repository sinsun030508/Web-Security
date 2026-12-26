"""페이지 분석의 응답 헤더 검사: CSP, 쿠키 속성, CORS, 버전 노출."""

import re

from lab.pcap_base import SESSION_COOKIE, clean

# 출처 목록에 이것이 있으면 아무 곳의 스크립트나 실행할 수 있다.
WIDE_SOURCES = {"*", "http:", "https:", "data:", "blob:", "http://*", "https://*"}


def parse_headers(text: str) -> list[tuple[str, str]]:
    """개발자 도구나 `curl -I`에서 복사한 헤더를 읽는다. 첫 줄의 응답 코드는 건너뛴다."""
    pairs, lines = [], [line.strip() for line in text[:50_000].splitlines()]
    if sum(line.endswith(":") for line in lines) >= 2:  # 크롬은 이름과 값을 다른 줄에 복사한다
        lines = [f"{line} {after}" if line.endswith(":") else line for line, after in zip(lines, [*lines[1:], ""])]
    for line in lines:
        name, colon, value = line.partition(":")
        if colon and re.fullmatch(r"[A-Za-z0-9-]{1,100}", name):
            pairs.append((name, value.strip()))
    return pairs


def read_csp(value: str) -> dict[str, list[str]]:
    rules = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            rules.setdefault(words[0].lower(), [w.lower() for w in words[1:]])  # 같은 지시어는 첫 번째만 유효
    return rules


def csp_problems(value: str) -> list[tuple[str, str, str, str]]:
    """(심각도, 제목, 까닭, 고치는 법)"""
    rules = read_csp(value)
    found = []
    script = rules.get("script-src", rules.get("default-src"))
    if script is None:
        found.append(("중간", "CSP가 스크립트를 제한하지 않음",
                      "`script-src`도 `default-src`도 없어 어디서 온 스크립트든 실행됩니다.",
                      "`default-src 'self'`부터 시작하세요."))
    else:
        exact = any(re.match(r"'(nonce-|sha(256|384|512)-)", s) for s in script)
        # 브라우저는 nonce나 해시가 있으면 'unsafe-inline'을, 'strict-dynamic'이 있으면 주소 목록을 무시한다.
        if "'unsafe-inline'" in script and not exact:
            found.append(("중간", "CSP가 페이지 안 스크립트를 모두 허용함",
                          "`'unsafe-inline'`이 있으면 XSS로 끼워 넣은 스크립트도 실행됩니다.",
                          "스크립트를 파일로 옮기거나 `'nonce-...'`로 허용할 것만 고르세요."))
        wide = [s for s in script if s in WIDE_SOURCES]
        if wide and "'strict-dynamic'" not in script:
            found.append(("중간", "CSP의 허용 범위가 너무 넓음",
                          f"`{wide[0]}`는 공격자의 사이트까지 허용합니다.",
                          "실제로 쓰는 주소만 적으세요."))
        if "'unsafe-eval'" in script:
            found.append(("낮음", "CSP가 eval을 허용함",
                          "글자를 코드로 실행하는 `eval`을 쓸 수 있어 XSS가 쉬워집니다.",
                          "`eval`을 쓰지 않게 고치고 `'unsafe-eval'`을 지우세요."))
    anywhere = [s for s in rules.get("connect-src", ()) if s in WIDE_SOURCES - {"data:", "blob:"}]
    if anywhere:
        found.append(("낮음", "CSP가 어디로든 자료를 보내게 함",
                      f"`connect-src`에 `{anywhere[0]}`가 있어, 믿고 넣은 스크립트가 바뀌면 화면의 값을 공격자의 사이트로 보낼 수 있습니다.",
                      "`connect-src`에 실제로 부르는 주소만 적으세요. `img-src`와 `form-action`도 함께 좁혀야 다른 길로 새지 않습니다."))
    if "base-uri" not in rules:
        found.append(("낮음", "CSP에 base-uri가 없음",
                      "공격자가 `<base>` 태그를 넣어 상대 주소 스크립트를 자기 사이트에서 불러오게 할 수 있습니다. "
                      "`default-src`는 이것을 대신하지 않습니다.", "`base-uri 'none'`을 더하세요."))
    if "object-src" not in rules and "default-src" not in rules:
        found.append(("낮음", "CSP에 object-src가 없음", "오래된 플러그인 내용을 막지 않습니다.",
                      "`object-src 'none'`을 더하세요."))
    return found


def header_problems(headers) -> list[tuple[str, str, str, str, str, str]]:
    """(심각도, 제목, 문제가 된 헤더, 까닭, 고치는 법, 심화 편)"""
    found = []
    given = {name.lower(): value for name, value in headers}
    for name, value in headers:
        name = name.lower()
        if name == "content-security-policy":
            found += [(severity, title, f"{name}: {value}", why, fix, "xss")
                      for severity, title, why, fix in csp_problems(value)]
        elif name == "set-cookie":
            cookie, _, rest = value.partition("=")
            flags = {part.strip().partition("=")[0].lower() for part in rest.split(";")[1:]}
            missing = [label for flag, label in (("httponly", "HttpOnly"), ("samesite", "SameSite"))
                       if flag not in flags]
            if missing and SESSION_COOKIE.search(cookie):
                found.append(("중간", "로그인 쿠키의 보호 속성 빠짐",
                              f"set-cookie: {cookie}=(가림);{';'.join(rest.split(';')[1:])}",
                              f"{', '.join(missing)}가 없어 XSS나 CSRF에 쿠키가 쓰이기 쉽습니다.",
                              "`HttpOnly; SameSite=Lax; Secure`를 붙이세요.", "csrf"))
        elif name in ("server", "x-powered-by", "x-aspnet-version") and re.search(r"\d", value):
            found.append(("낮음", "서버 프로그램의 버전이 보임", f"{name}: {value}",
                          "공격자가 이 버전에 알려진 약점을 바로 찾아볼 수 있습니다.",
                          "버전을 숨기고, 무엇보다 최신 버전을 쓰세요.", "errors"))
    origin = given.get("access-control-allow-origin", "")
    if origin == "null" or (origin and origin != "*"
                            and "origin" not in given.get("vary", "").lower()
                            and given.get("access-control-allow-credentials", "").lower() == "true"):
        found.append(("중간", "CORS 설정 확인 필요", f"access-control-allow-origin: {origin}",
                      "로그인한 사용자의 응답을 다른 사이트가 읽게 둔 설정입니다. 요청의 Origin을 그대로 "
                      "되돌려 주고 있다면 아무 사이트나 읽을 수 있습니다.",
                      "믿는 사이트 목록과 정확히 비교하고 `Vary: Origin`을 붙이세요. `null`은 허용하지 마세요.", "cors"))
    return [(s, t, clean(source, 300), why, fix, deep) for s, t, source, why, fix, deep in found]
