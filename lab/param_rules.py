"""같은 요청의 값을 서버마다 저마다 어떻게 읽는지.

Flask, Express(처음 설정의 간단한 읽기와 extended), PHP, Go를 흉내 낸다. 기대값은 모두 진짜 프로그램에서 본 것이다.
"""

import codecs
import re
from urllib.parse import parse_qsl, unquote_to_bytes

# Werkzeug처럼, 글자가 되지 않는 바이트는 %FF 꼴로 남긴다.
codecs.register_error("lab.hex", lambda e: ("".join(f"%{b:02X}" for b in e.object[e.start:e.end]), e.end))


class Row(dict):
    """자바스크립트의 배열. 번호 → 값이고, 비어 있는 칸은 나중에 없앤다."""

    pair = False

    def push(self, value):
        self[max(self, default=-1) + 1] = value


class Far(dict):
    """qs가 스무 칸을 넘는 번호를 받았을 때 만드는 객체. 값이 더 오면 다음 번호에 놓는다."""

    named = False

    def push(self, value):
        self[str(max((int(k) for k in self if k.isdecimal()), default=-1) + 1)] = value


def text_of(raw):
    return unquote_to_bytes(raw.replace("+", " ")).decode("utf-8", "replace")


def pairs(query, blank=False):
    """`&`로 나눈 (이름, 값). 풀기 전의 글이다."""
    for part in query.split("&"):
        if part or blank:
            name, _, value = part.partition("=")
            yield name, value


def flask(query):
    """request.args나 request.form: 이름 → 값들. get()은 첫 번째를 준다."""
    out = {}
    for name, value in parse_qsl(query, keep_blank_values=True, errors="lab.hex"):
        out.setdefault(name, []).append(value)
    return out


def simple(query):
    """Express 5의 처음 설정(노드의 querystring): 거듭되면 배열, `[ ]`는 이름의 글자일 뿐이다."""
    out = {}
    for name, value in pairs(query):
        name, value = text_of(name), text_of(value)
        if name in out:
            out[name] = [*(out[name] if isinstance(out[name], list) else [out[name]]), value]
        else:
            out[name] = value
    return out


def go(query):
    """Go의 url.ParseQuery: `;`가 든 조각과 잘못 적은 `%`는 버린다. Get()은 첫 번째를 준다."""
    out = {}
    for name, value in pairs(query):
        if ";" not in name + value and not re.search(r"%(?![0-9A-Fa-f]{2})", name + value):
            out.setdefault(text_of(name), []).append(text_of(value))
    return out


def php(query):
    """PHP의 $_GET과 $_POST: 뒤의 것이 이기고, `[ ]`로 배열을 만들며, 이름의 점과 빈칸을 밑줄로 바꾼다."""
    out = {}
    for name, value in pairs(query):
        name, value = text_of(name).split("\0")[0].lstrip(" "), text_of(value)
        head, bracket, rest = name.partition("[")
        if not head:
            continue
        keys = []
        if bracket:
            left = "[" + rest
            while left.startswith("[") and (end := left.find("]")) > 0:
                keys.append(left[1:end].lstrip(" \t\r\n") if left[1:end].isspace() else left[1:end])
                left = left[end + 1:]
            if not keys:
                head += "_" + rest.replace("[", "_")
        put(out, re.sub(r"[ .]", "_", head), keys, value)
    return tidy(out)


def php_mixed(url, form):
    """$_REQUEST(처음 설정): 본문이 이기고, 배열은 안까지 합친다. 둘은 php()가 준 것이다."""
    if not isinstance(url, (dict, list)) or not isinstance(form, (dict, list)):
        return form
    a, b = ({number(str(k)): v for k, v in (enumerate(x) if isinstance(x, list) else x.items())} for x in (url, form))
    return tidy(a | {k: php_mixed(a[k], v) if k in a else v for k, v in b.items()})


def number(key):
    return int(key) if isinstance(key, str) and re.fullmatch(r"0|-?[1-9]\d{0,17}", key) else key


def put(box, name, keys, value):
    here, at = box, number(name)
    for key in keys:
        if not isinstance(here.get(at), dict):
            here[at] = {}
        here = here[at]
        at = max([-1, *(k for k in here if isinstance(k, int))]) + 1 if key == "" else number(key)
    here[at] = value


def tidy(value):
    if not isinstance(value, dict):
        return value
    done = {k: tidy(v) for k, v in value.items()}
    if done and list(done) == list(range(len(done))) and value is not None:
        return list(done.values())
    return {str(k): v for k, v in done.items()}


def pieces(name, depth):
    """qs가 이름을 나눈 조각: `a[b][]` → a, [b], []"""
    if not depth:
        return [name] if name else []
    first = name.find("[")
    head = name[:first] if first >= 0 else name
    out, at = [head] if head else [], first
    while at >= 0 and len(out) < depth + bool(head):
        inside, end = 0, -1
        for i in range(at, len(name)):
            inside += (name[i] == "[") - (name[i] == "]")
            if inside == 0:
                end = i
                break
        if end < 0:
            break
        out.append(name[at:end + 1])
        at = name.find("[", end + 1)
    if at >= 0:
        out.append("[" + name[at:] + "]")
    return out


def extended(query, limit=20, depth=5):
    """Express의 extended 읽기(qs): 안의 값까지 객체와 배열로 만든다. 주소는 스무 칸, 다섯 겹까지다."""
    flat = {}
    for part in re.sub("%5D", "]", re.sub("%5B", "[", query, flags=re.I), flags=re.I).split("&")[:1000]:
        if not part:
            continue
        at = part.find("]=")
        at = at + 1 if at >= 0 else part.find("=")
        name, value = (part, "") if at < 0 else (part[:at], part[at + 1:])
        name, value = script_text(name), script_text(value)
        if name in flat:
            flat[name] = [*(flat[name] if isinstance(flat[name], list) else [flat[name]]), value]
        else:
            flat[name] = value
    out = {}
    for name, value in flat.items():
        keys = pieces(name, depth)
        leaf = Row(enumerate(value)) if isinstance(value, list) else value
        for key in reversed(keys):
            bare = key[1:-1] if key[:1] == "[" and key[-1:] == "]" else key
            if key == "[]":
                leaf = leaf if isinstance(leaf, Row) else Row({0: leaf})
            elif key != bare and re.fullmatch(r"0|[1-9]\d{0,8}", bare) and int(bare) < limit:
                leaf = Row({int(bare): leaf})
            elif key != bare and re.fullmatch(r"[1-9]\d{0,8}", bare):
                leaf = Far({bare: leaf})
            else:
                leaf = {bare: leaf} if bare != "__proto__" else {}
        if keys:
            out = merge(out, leaf)
    return dense(out)


def express_body(body, deep=False):
    """Express의 본문 읽기(express.urlencoded). 32겹을 넘으면 400으로 물리친다."""
    count = body.count("&") + 1
    return extended(body, max(100, count), 32) if deep else extended(body, count, 0)


def script_text(raw):
    """decodeURIComponent처럼: 풀 수 없으면 그대로 둔다."""
    raw = raw.replace("+", " ")
    if re.search(r"%(?![0-9A-Fa-f]{2})", raw):
        return raw
    try:
        return unquote_to_bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        return raw


def paired(a, b):
    out = Row({0: a, 1: b})
    out.pair = True
    return out


def merge(a, b):
    if not isinstance(b, dict):
        if isinstance(a, (Row, Far)):
            a.push(b)
            return a
        return paired(a, b)
    if not isinstance(a, dict):
        if isinstance(b, Far):
            return Far({"0": a, **b})
        return Row({0: a, **{i + 1: v for i, v in b.items()}}) if isinstance(b, Row) else paired(a, b)
    if isinstance(a, Row) and isinstance(b, Row):
        for i, value in b.items():
            if i not in a:
                a[i] = value
            elif isinstance(a[i], dict) and isinstance(value, dict):
                a[i] = merge(a[i], value)
            else:
                a.push(value)
        return a
    if isinstance(a, Far) and not a.named and isinstance(b, (Row, Far)) or isinstance(a, Row) and not a.pair and isinstance(b, Far):
        a = Far({str(k): v for k, v in a.items()})
        for key, value in b.items():
            if str(key) not in a:
                a[str(key)] = value
            elif isinstance(a[str(key)], dict) and isinstance(value, dict):
                a[str(key)] = merge(a[str(key)], value)
            else:
                a.push(value)
        return a
    if isinstance(a, Row):
        old, a = a, Far() if a.pair else {}
        a.update({str(k): v for k, v in old.items()})
    if isinstance(b, Far):
        a = Far(a)
    if isinstance(b, Row):
        b = {str(k): v for k, v in b.items()}
    if isinstance(a, Far):
        a.named = a.named or any(not k.isdecimal() for k in b)
    for key, value in b.items():
        a[key] = merge(a[key], value) if key in a else value
    return a


def dense(value):
    if isinstance(value, Row):
        return [dense(value[i]) for i in sorted(value)]
    return {k: dense(v) for k, v in value.items()} if isinstance(value, dict) else value
