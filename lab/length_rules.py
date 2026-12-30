"""같은 글의 길이를 언어와 데이터베이스마다 몇으로 세고, 정한 길이에서 어떻게 자르는지. 규칙만 옮겼다."""

import unicodedata

UNITS = {"byte": "UTF-8 바이트", "unit": "UTF-16 단위", "code": "코드 포인트", "seen": "보이는 글자"}
COUNTS = [  # (세는 단위, 언어, 부르는 방법)
    ("byte", "Go", "len(s)"), ("byte", "PHP", "strlen($s)"), ("byte", "Rust", "s.len()"), ("byte", "MySQL", "LENGTH(s)"), ("byte", "Python", "len(s.encode())"), ("byte", "Ruby", "s.bytesize"),
    ("unit", "JavaScript", "s.length"), ("unit", "Java, Kotlin", "s.length()"), ("unit", "C#", "s.Length"), ("unit", "HTML", 'maxlength="…"'),
    ("code", "Python", "len(s)"), ("code", "Go", "utf8.RuneCountInString(s)"), ("code", "PHP", "mb_strlen($s)"), ("code", "Ruby", "s.length"), ("code", "Java", "s.codePointCount(0, s.length())"), ("code", "MySQL", "CHAR_LENGTH(s), VARCHAR(n)"), ("code", "PostgreSQL", "length(s), VARCHAR(n)"),
    ("seen", "JavaScript", "Intl.Segmenter"), ("seen", "PHP", "grapheme_strlen($s)"), ("seen", "Ruby", "s.grapheme_clusters.length"), ("seen", "Swift", "s.count"),
]
CUTS = {
    "code": ("Python s[:n], PHP mb_substr, Ruby s[0, n]", "code"), "unit": ("JavaScript s.slice(0, n), Java substring", "unit"), "byte": ("Go s[:n], PHP substr", "byte"),
    "loose": ("MySQL VARCHAR(n), 느슨한 모드", "code"), "old": ("MySQL VARCHAR(n) utf8mb3, 느슨한 모드", "code"), "strict": ("MySQL VARCHAR(n), 엄격한 모드", "code"), "pg": ("PostgreSQL VARCHAR(n)", "code"), "cast": ("PostgreSQL s::varchar(n)", "code"),
}
BCRYPT = 72
HASHERS = [  # (언어, 라이브러리, 72바이트가 넘을 때 해시, 72바이트가 넘을 때 확인)
    ("PHP", "password_hash 8.3", "뒤를 버림", "뒤를 버림"), ("JavaScript", "bcrypt 6, bcryptjs 3", "뒤를 버림", "뒤를 버림"), ("Ruby", "bcrypt 3.1", "뒤를 버림", "뒤를 버림"), ("Python", "bcrypt 4", "뒤를 버림", "뒤를 버림"),
    ("Python", "bcrypt 5", "오류", "오류"), ("Go", "x/crypto/bcrypt 0.62", "오류", "뒤를 버림"), ("Java", "Spring Security 6.2", "뒤를 버림", "뒤를 버림"), ("Java", "Spring Security 6.5", "오류", "뒤를 버림"),
]
PICTURES = [(0xA9, 0xA9), (0xAE, 0xAE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139), (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B), (0x2328, 0x2328), (0x23CF, 0x23CF), (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x24C2, 0x24C2), (0x25AA, 0x25AB), (0x25B6, 0x25B6), (0x25C0, 0x25C0), (0x25FB, 0x25FE),
            (0x2600, 0x2604), (0x260E, 0x260E), (0x2611, 0x2611), (0x2614, 0x2615), (0x2618, 0x2618), (0x261D, 0x261D), (0x2620, 0x2620), (0x2622, 0x2623), (0x2626, 0x2626), (0x262A, 0x262A), (0x262E, 0x262F), (0x2638, 0x263A), (0x2640, 0x2640), (0x2642, 0x2642), (0x2648, 0x2653), (0x265F, 0x2660), (0x2663, 0x2663), (0x2665, 0x2666), (0x2668, 0x2668), (0x267B, 0x267B), (0x267E, 0x267F),
            (0x2692, 0x2697), (0x2699, 0x2699), (0x269B, 0x269C), (0x26A0, 0x26A1), (0x26A7, 0x26A7), (0x26AA, 0x26AB), (0x26B0, 0x26B1), (0x26BD, 0x26BE), (0x26C4, 0x26C5), (0x26C8, 0x26C8), (0x26CE, 0x26CF), (0x26D1, 0x26D1), (0x26D3, 0x26D4), (0x26E9, 0x26EA), (0x26F0, 0x26F5), (0x26F7, 0x26FA), (0x26FD, 0x26FD), (0x2702, 0x2702), (0x2705, 0x2705), (0x2708, 0x270D), (0x270F, 0x270F), (0x2712, 0x2712), (0x2714, 0x2714),
            (0x2716, 0x2716), (0x271D, 0x271D), (0x2721, 0x2721), (0x2728, 0x2728), (0x2733, 0x2734), (0x2744, 0x2744), (0x2747, 0x2747), (0x274C, 0x274C), (0x274E, 0x274E), (0x2753, 0x2755), (0x2757, 0x2757), (0x2763, 0x2764), (0x2795, 0x2797), (0x27A1, 0x27A1), (0x27B0, 0x27B0), (0x27BF, 0x27BF), (0x2934, 0x2935), (0x2B05, 0x2B07), (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55), (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299),
            (0x1F000, 0x1F0FF), (0x1F10D, 0x1F10F), (0x1F12F, 0x1F12F), (0x1F16C, 0x1F171), (0x1F17E, 0x1F17F), (0x1F18E, 0x1F18E), (0x1F191, 0x1F19A), (0x1F1AD, 0x1F1E5), (0x1F201, 0x1F20F), (0x1F21A, 0x1F21A), (0x1F22F, 0x1F22F), (0x1F232, 0x1F23A), (0x1F23C, 0x1F23F), (0x1F249, 0x1F3FA), (0x1F400, 0x1F53D), (0x1F546, 0x1F64F), (0x1F680, 0x1F6FF), (0x1F774, 0x1F77F), (0x1F7D5, 0x1F7FF), (0x1F80C, 0x1F80F), (0x1F848, 0x1F84F), (0x1F85A, 0x1F85F), (0x1F888, 0x1F88F), (0x1F8AE, 0x1F8FF),
            (0x1F90C, 0x1F93A), (0x1F93C, 0x1F945), (0x1F947, 0x1FAFF), (0x1FC00, 0x1FFFD)]


def kind(char):
    """글자를 묶을 때 맡는 일."""
    code = ord(char)
    if code < 0x300:
        return "crlf"[:2] if code == 13 else "lf" if code == 10 else "control" if code < 32 or 126 < code < 160 or code == 0xAD else "picture" if code in (0xA9, 0xAE) else "other"
    if code == 0x200D:
        return "joiner"
    if 0x1100 <= code < 0x1160 or 0xA960 <= code <= 0xA97C:
        return "lead"
    if 0x1160 <= code < 0x11A8 or 0xD7B0 <= code <= 0xD7C6:
        return "vowel"
    if 0x11A8 <= code < 0x1200 or 0xD7CB <= code <= 0xD7FB:
        return "tail"
    if 0xAC00 <= code <= 0xD7A3:
        return "lead vowel tail" if (code - 0xAC00) % 28 else "lead vowel"
    if 0x1F1E6 <= code <= 0x1F1FF:
        return "flag"
    group = unicodedata.category(char)
    if group in ("Mn", "Me") or code == 0x200C or 0x1F3FB <= code <= 0x1F3FF or 0xFF9E <= code <= 0xFF9F or 0xE0020 <= code <= 0xE007F or code in (0x302E, 0x302F):
        return "extend"
    if group == "Mc" or code in (0xE33, 0xEB3):
        return "mark"
    if group in ("Cc", "Cf", "Zl", "Zp"):
        return "control"
    return "picture" if any(low <= code <= high for low, high in PICTURES) else "other"


def seen(text):
    """보이는 글자(확장 문자소)로 나눈다. 한글, 라틴 글자, 그림 글자는 되지만 인도 글자의 이어 쓰기는 다를 수 있다."""
    out, before, picture, flags = [], "", False, 0
    for char in text:
        now = kind(char)
        joined = False
        if before == "cr" and now == "lf":
            joined = True
        elif not before or before in ("cr", "lf", "control") or now in ("cr", "lf", "control"):
            joined = False
        elif now in ("extend", "joiner", "mark"):
            joined = True
        elif before == "lead" and now.startswith(("lead", "vowel")) or before in ("vowel", "lead vowel") and now in ("vowel", "tail") or before in ("tail", "lead vowel tail") and now == "tail":
            joined = True
        elif before == "joiner" and now == "picture" and picture:
            joined = True
        elif before == now == "flag" and flags % 2:
            joined = True
        flags = flags + 1 if now == "flag" else 0
        if now == "picture":
            picture = True
        elif not joined or now != "extend" and now != "joiner" or before == "joiner":
            picture = False  # 그림 글자를 잇는 joiner는 하나뿐이어야 한다
        if joined:
            out[-1] += char
        else:
            out.append(char)
        before = now
    return out


def count(text):
    return {"byte": len(text.encode()), "unit": len(text.encode("utf-16-le")) // 2, "code": len(text), "seen": len(seen(text))}


def cut(way, text, n):
    """n에서 자른 글. 거절하면 None. 반으로 잘린 글자는 �로 보인다."""
    if way == "unit":
        return text.encode("utf-16-le")[:n * 2].decode("utf-16-le", "replace")
    if way == "byte":
        return text.encode()[:n].decode("utf-8", "replace")
    if way == "old":
        return "".join("?" if ord(c) > 0xFFFF else c for c in text)[:n]
    if way == "strict" and text[n:].strip(" \t\n\v\f\r") or way == "pg" and text[n:].strip(" "):
        return None
    return text[:n]
