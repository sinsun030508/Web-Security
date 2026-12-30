"""README에 적은 가장 낮은 버전(3.10)에서도 읽히는 문법인지 확인한다."""

import ast
import io
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
FILES = sorted([*ROOT.glob("lab/*.py"), *ROOT.glob("tests/*.py"), *ROOT.glob("tools/*.py")])


def new_fstrings(source):
    """3.12부터만 되는 f-string: 넣는 식 안에 바깥과 같은 따옴표나 역슬래시가 있다. 그런 줄 번호들."""
    opened, bad = [], []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        name, text = tokenize.tok_name[token.type], token.string
        if opened and name in ("STRING", "FSTRING_START"):
            quote = text.lstrip("rRbBuUfF")
            if any(outer in quote for outer in opened) or "\\" in text:
                bad.append(token.start[0])
        if name == "FSTRING_START":
            opened.append(text.lstrip("rRfF"))
        elif name == "FSTRING_END":
            opened.pop()
    return bad


@pytest.mark.parametrize("path", FILES, ids=lambda path: path.stem)
def test_reads_on_python_310(path):
    source = path.read_text("utf-8")
    ast.parse(source, feature_version=(3, 10))
    if sys.version_info >= (3, 12):  # 그 전 버전에서는 이 파일들을 읽는 것 자체가 확인이다
        assert new_fstrings(source) == []


@pytest.mark.skipif(sys.version_info < (3, 12), reason="이 버전에서는 f-string을 나눠 읽지 못한다")
def test_new_fstrings_are_noticed():
    assert new_fstrings('a = f"{b["c"]}"\n') == [1]
    assert new_fstrings("a = f'{\"\\n\".join(b)}'\n") == [1]
    assert new_fstrings("a = f\"{b['c']}\\n\"\nc = f'''{d[\"e\"]}'''\n") == []
