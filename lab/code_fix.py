"""고친 코드 만들기: 예시 대신, 검사한 코드의 이름과 문장을 그대로 써서 고친 줄을 보여 준다.

pieces는 이어 붙인 문자열의 조각들이다. 코드에 적힌 글은 str, 끼워 넣은 값은 문법 나무의 노드다.
"""

import ast
import re

from lab.pcap_base import clean

NAME_SPOT = re.compile(r"\b(from|join|into|update|table|order\s+by|group\s+by|asc|desc|select|set|column)\s*[\"`\[]?$|[.\"`\[]$|"
                       r"\border\s+by\s+[\w{}., ]{1,200}\s$", re.I)
MAX_GOOD = 1500


def write(node) -> str:
    return ast.unparse(node)


def sql(call, pieces, risky) -> str:
    """이어 붙인 자리를 물음표로 바꾸고 값은 따로 넘긴다."""
    text, values, names = "", [], []
    pieces = list(pieces)
    for i, piece in enumerate(pieces):
        if isinstance(piece, str):
            text += piece
            continue
        shown = write(piece)
        after = pieces[i + 1] if i + 1 < len(pieces) and isinstance(pieces[i + 1], str) else ""
        before = re.search(r"(['\"])(%?)$", text)
        end = re.match(rf"(%?){before.group(1)}", after) if before else None
        if before and end:
            text = text[:before.start()] + "?"
            pieces[i + 1] = after[end.end():]
            values.append(f'f"{before.group(2)}{{{shown}}}{end.group(1)}"' if before.group(2) or end.group(1) else shown)
        elif NAME_SPOT.search(text) or not risky(piece):
            names += [shown] if risky(piece) else []
            text += f"{{{shown}}}"
        else:
            text += "?"
            values.append(shown)
    text = " ".join(text.split())
    quote = '"' if '"' not in text else "'''"
    lines = [f"if {name} not in ALLOWED:  # 표나 열 이름, 정렬 방향은 물음표로 못 넘기니 허용 목록으로 확인\n    abort(400)" for name in dict.fromkeys(names)]
    params = f", ({', '.join(values)}{',' if len(values) == 1 else ''})" if values else ""
    return "\n".join([*lines, f"{write(call.func)}({'f' if '{' in text else ''}{quote}{text}{quote}{params})"])


def shell(call, pieces, _risky) -> str:
    words = [""]
    for piece in pieces:
        if isinstance(piece, str):
            if re.search(r"[|;&<>$`]", piece):
                return ""  # 셸 기능을 쓰는 명령은 자동으로 옮길 수 없다
            first, *rest = re.split(r"\s+", piece.replace('"', "").replace("'", ""))
            words[-1] += first
            words += rest
        else:
            words[-1] += "\0" + write(piece) + "\0"
    items = []
    for word in filter(None, words):
        inside = re.fullmatch(r"\0([^\0]*)\0", word)
        items.append(inside.group(1) if inside else 'f"' + re.sub(r"\0([^\0]*)\0", r"{\1}", word) + '"' if "\0" in word else f'"{word}"')
    return f"subprocess.run([{', '.join(items)}])  # 값이 -로 시작하지 않는지도 확인"


def template(call, pieces, _risky) -> str:
    text, names = "", []
    for piece in pieces:
        if isinstance(piece, str):
            text += piece
            continue
        name = piece.id if isinstance(piece, ast.Name) else f"value{len(names) + 1}"
        text += f"{{{{ {name} }}}}"
        names.append(f"{name}={write(piece)}")
    values = ", ".join(dict.fromkeys(names))
    if write(call.func).endswith("render_template_string"):
        return f"{write(call.func)}({text!r}, {values})"
    return f"{write(call.func)}({text!r}).render({values})"


def html(statement, pieces, risky) -> str:
    text = "".join(p.replace("{", "{{").replace("}", "}}") if isinstance(p, str) else
                   f"{{escape({write(p)})}}" if risky(p) else f"{{{write(p)}}}" for p in pieces)
    shown = f"f'''{text}'''" if '"' in text or "\n" in text else f'f"{text}"'
    return f"from markupsafe import escape\nreturn {shown}" if isinstance(statement, ast.Return) else ""


MAKERS = {"sqli": sql, "cmdi": shell, "ssti": template, "xss": html}


def tailor(key, node, pieces, risky) -> str:
    """이 코드에 맞춘 고친 줄. 자신 있게 고칠 수 없으면 빈 글자."""
    if key not in MAKERS or not any(isinstance(p, str) for p in pieces) or all(isinstance(p, str) for p in pieces):
        return ""
    good = MAKERS[key](node, pieces, risky)
    return good if len(good) <= MAX_GOOD and clean(good, MAX_GOOD + 1) else ""
