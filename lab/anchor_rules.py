"""같은 정규식과 값을 언어마다 저마다 어떻게 맞춰 보는지.

정규식을 조각으로 나눈 뒤, 그 언어에서의 뜻과 같은 파이썬 정규식으로 옮겨 맞춰 본다. 기대값은 모두 진짜 프로그램에서 본 것이다.
"""

import re
import warnings

LANGS = {"python": "Python", "js": "JavaScript", "php": "PHP", "phpu": "PHP (u)", "java": "Java", "go": "Go", "ruby": "Ruby"}
MAX_PATTERN, MAX_VALUE = 300, 200
JS_SPACE = r"\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
# i 표시에서 파이썬만 같은 글자로 보는 것. 다른 곳에 없는 글자로 바꾸어 떼어 놓는다
FOLDS = {"python": "", "js": "\u017f\u212a\u0130\u0131", "phpu": "\u0130\u0131", "go": "\u0130\u0131", "ruby": "\u0130\u0131", "java": "", "php": ""}
TOKEN = re.compile(r"""
    (?P<esc>\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.))
  | (?P<cls>\[\^?\]?(?:\\.|[^\]\\])*\])
  | (?P<open>\((?:\?(?:[:=!]|<[=!]|P?<[A-Za-z_]\w*>))?)
  | (?P<close>\))
  | (?P<rep>(?:[*+?]|\{\d{1,3}(?:,\d{0,3})?\})\??)
  | (?P<bar>\|) | (?P<dot>\.) | (?P<head>\^) | (?P<tail>\$)
  | (?P<char>[^\\\[\](){}*+?|.^$])
""", re.X | re.S)


class Unknown(ValueError):
    """이 도구가 옮길 줄 모르는 모양"""


class NotHere(ValueError):
    """이 언어에는 없는 모양이라 그 언어가 오류를 낸다"""


def split(pattern):
    out, at = [], 0
    while at < len(pattern):
        m = TOKEN.match(pattern, at)
        if not m:
            raise Unknown(f"`{pattern[at:at + 5]}` 모양은 옮길 줄 모릅니다. 중괄호와 대괄호를 글자로 쓰려면 앞에 `\\`를 붙여 주세요.")
        kind = m.lastgroup
        if kind == "rep" and (not out or out[-1][0] in ("rep", "head", "tail", "bar") or out[-1][0] == "open" or out[-1][1] in ("\\b", "\\B", "\\A", "\\z", "\\Z")):
            raise Unknown("되풀이 표시가 놓인 자리를 읽지 못했습니다.")
        out.append((kind, m[0]))
        at = m.end()
    depth = 0
    for kind, _text in out:
        depth += (kind == "open") - (kind == "close")
        if depth < 0:
            break
    if depth:
        raise Unknown("괄호의 짝이 맞지 않습니다.")
    return out


def shorthand(letter, lang):
    """`\\d`, `\\w`, `\\s`가 그 언어에서 뜻하는 글자들(대괄호 안에 넣을 모양). 파이썬의 것 그대로면 None"""
    low = letter.lower()
    if lang == "python":
        return None
    if lang == "phpu":  # 유니코드의 글자를 쓴다
        return None if low != "s" else r"\t\n\v\f\r \x85\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
    if low == "d":
        return "0-9"
    if low == "w":
        return "A-Za-z0-9_"
    return {"js": JS_SPACE, "go": r"\t\n\f\r "}.get(lang, r"\t\n\v\f\r ")


def one_char(text, lang):
    """백슬래시 하나와 그 뒤의 글자를 같은 뜻의 글자로"""
    letter = text[1]
    if letter in "tnrfv":
        return text
    if letter == "x":
        if len(text) == 4:
            if int(text[2:], 16) > 127:
                raise Unknown("`\\x80`보다 큰 값은 옮길 줄 모릅니다. 그 글자를 그대로 적어 주세요.")
            return text
    elif letter == "u" and len(text) == 6:
        if lang in ("php", "phpu", "go"):
            raise NotHere("`\\u`를 모릅니다")
        return re.escape(chr(int(text[2:], 16)))
    elif not letter.isalnum() and letter.isascii():
        return re.escape(letter)
    raise Unknown(f"`{text}`는 옮길 줄 모릅니다.")


def class_of(text, lang):
    inner, mark = text[1:-1], ""
    if inner.startswith("^"):
        inner, mark = inner[1:], "^"
    if not inner or inner.startswith("]") or "[" in re.sub(r"\\.", "", inner) or "&&" in inner or "--" in inner or "||" in inner or "~~" in inner:
        raise Unknown(f"`{text[:20]}` 모양은 옮길 줄 모릅니다. 대괄호 안의 `[`와 `]`에는 `\\`를 붙여 주세요.")
    parts, fixed, at = [], [], 0
    while at < len(inner):
        if inner[at] != "\\":
            parts.append("\\" + inner[at] if inner[at] in "^[]" else inner[at])
            at += 1
            continue
        size = 4 if inner[at + 1:at + 2] == "x" else 6 if inner[at + 1:at + 2] == "u" else 2
        piece = inner[at:at + size]
        at += size
        if piece[1:] in "dws" and len(piece) == 2:
            (fixed if lang == "ruby" else parts).append(shorthand(piece[1], lang) or piece)
        elif piece[1:] in "DWS" and len(piece) == 2:
            raise Unknown("대괄호 안의 `\\D`, `\\W`, `\\S`는 옮길 줄 모릅니다.")
        else:
            parts.append(one_char(piece, lang))
        if inner[at:at + 1] == "-" and at + 1 < len(inner) and piece[1:] in "dws":
            raise Unknown(f"`{text[:20]}`의 `-`는 언어마다 달라 옮길 줄 모릅니다. `\\-`로 적어 주세요.")
    if fixed:  # 루비의 `\\w`는 `i`가 있어도 다른 글자를 더 받지 않는다
        both = f"(?-i:[{''.join(fixed)}])" + (f"|[{''.join(parts)}]" if parts else "")
        return f"(?:(?!{both})(?s:.))" if mark else f"(?:{both})"
    return "[" + mark + "".join(parts) + "]"


ENDS = {  # `$`와 `\\Z`: 글의 끝. 언어에 따라 맨 끝의 줄바꿈 앞에서도 맞는다
    "java": r"(?:(?=\Z|\r\n\Z|[\r\x85\u2028\u2029]\Z)|(?<!\r)(?=\n\Z))",
}
NEWLINE = {"js": r"\n\r\u2028\u2029", "java": r"\n\r\x85\u2028\u2029"}


def translate(pattern, flags, lang):
    """(파이썬 정규식, 파이썬의 표시)"""
    many, dot_all, ignore = "m" in flags, "s" in flags, "i" in flags
    if lang == "ruby":  # `m`은 `.`이 줄바꿈도 받는다는 뜻이고, `^`와 `$`는 언제나 줄마다 본다
        dot_all, many = many, True
    last = ENDS.get(lang, r"(?=\n?\Z)")
    lines = NEWLINE.get(lang, r"\n")
    out, stack = [], []
    for kind, text in split(pattern):
        if kind == "esc":
            letter = text[1]
            if letter in "dwsDWS":
                short = shorthand(letter, lang)
                made = text if short is None else f"[{'^' if letter.isupper() else ''}{short}]"
                out.append(f"(?-i:{made})" if lang == "ruby" else made)
            elif letter in "bB":
                word = shorthand("w", lang)
                if lang == "python":
                    out.append(text)
                    continue
                if word and lang != "ruby":  # 루비의 `\\b`는 `\\w`와 달리 유니코드의 글자를 본다
                    edge = f"(?-i:(?<=[{word}])(?![{word}])|(?<![{word}])(?=[{word}]))"
                else:
                    edge = r"\b"
                out.append(edge if letter == "b" else f"(?!{edge})")
            elif letter in "AzZ":
                if lang == "js":  # 자바스크립트에는 없어서 그냥 글자로 본다
                    out.append(letter)
                elif letter == "A":
                    out.append(r"\A")
                elif letter == "z":
                    if lang == "python":
                        raise NotHere("`\\z`는 3.14부터 있고, 그 전에는 `\\Z`로 적습니다")
                    out.append(r"\Z")
                elif lang == "go":
                    raise NotHere("`\\Z`를 모릅니다")
                else:
                    out.append(r"\Z" if lang == "python" else last)
            else:
                out.append(one_char(text, lang))
        elif kind == "cls":
            out.append(class_of(text, lang))
        elif kind == "open":
            stack.append(text)
            if lang == "go" and text[2:3] in ("=", "!") or lang == "go" and text[2:4] in ("<=", "<!"):
                raise NotHere("앞뒤를 살피는 괄호를 모릅니다")
            if "P<" in text and lang in ("js", "java", "ruby"):
                raise NotHere("`(?P<이름>)`을 모릅니다")
            if text.startswith("(?<") and text[3] not in "=!":
                if lang == "python":
                    raise NotHere("`(?<이름>)`을 모릅니다")
                text = "(?:"
            out.append("(?:" if "P<" in text else text)
        elif kind == "dot":
            out.append(r"(?s:.)" if dot_all else f"[^{lines}]")
        elif kind == "head":
            out.append(r"\A" if not many else {"js": rf"(?:\A|(?<=[{lines}]))", "java": r"(?:\A(?!\Z)|(?<=[\n\x85\u2028\u2029])(?!\Z)|(?<=\r)(?!\n|\Z))", "ruby": r"(?:\A|(?<=\n)(?!\Z))"}.get(lang, r"(?:\A|(?<=\n)(?!\Z))" if lang.startswith("php") else r"(?:\A|(?<=\n))"))
        elif kind == "tail":
            if many:
                out.append({"js": rf"(?=[{lines}]|\Z)", "java": r"(?:(?=[\r\x85\u2028\u2029]|\Z)|(?<!\r)(?=\n))"}.get(lang, r"(?=\n|\Z)"))
            else:
                out.append(r"\Z" if lang in ("js", "go") or lang.startswith("php") and "D" in flags else last)
        elif kind == "char":
            out.append(re.escape(text))
        else:
            out.append(text)
    ascii_only = lang in ("php", "java")
    return "".join(out), (re.I if ignore else 0) | (re.A if ascii_only else 0)


def apart(text, pattern, lang, ignore):
    """`i`에서 파이썬만 같게 보는 글자를 대소문자가 없는 글자로 바꿔 둔다."""
    if not ignore:
        return text
    for i, letter in enumerate(FOLDS[lang]):
        if letter not in pattern:
            text = text.replace(letter, chr(0xA000 + i))
    return text


def matcher(pattern, flags, lang):
    """값을 받아 ({부르는 방법: 맞는지}, 값이 통째로 정규식에 들어맞는지)를 주는 함수. 읽을 수 없는 정규식이면 Unknown이나 NotHere"""
    made, marks = translate(pattern, flags, lang)
    data = (lambda t: t.encode().decode("latin-1")) if lang == "php" else (lambda t: t)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            rule = re.compile(data(made) if lang == "php" else made, marks)
    except (re.error, OverflowError):
        raise Unknown("정규식으로 읽지 못했습니다.") from None

    def look(value):
        value = data(apart(value, pattern, lang, "i" in flags))
        whole = bool(rule.fullmatch(value))
        if lang == "python":
            return {"re.search": bool(rule.search(value)), "re.match": bool(rule.match(value)), "re.fullmatch": whole}, whole
        if lang == "java":
            return {"find()": bool(rule.search(value)), "matches()": whole}, whole
        return {{"js": ".test()", "php": "preg_match", "phpu": "preg_match", "go": "MatchString", "ruby": "match?"}[lang]: bool(rule.search(value))}, whole
    return look
