"""고치기 전과 뒤의 코드 견주기: 서버 코드 검사를 두 번 하고, 없어진 문제와 남은 문제, 새로 생긴 문제를 나눈다.

줄 번호는 고치면 밀리므로 문제의 종류와 그 줄의 글로 짝을 맞춘다.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from flask import render_template, request

from lab.code_check import LANGS, check_code, guess_lang
from lab.code_practice import TASKS
from lab.deep import TOPICS
from lab.pcap_base import SEVERITY_ORDER

EXAMPLES = ["회원 검색", "사진 가져오기", "상품 찾기"]


@dataclass
class Compared:
    gone: list = field(default_factory=list)
    left: list = field(default_factory=list)  # [(예전, 지금)]
    new: list = field(default_factory=list)


def compare(old, now) -> Compared:
    """먼저 줄의 글까지 같은 것끼리, 그다음 같은 종류의 문제끼리 앞에서부터 짝을 짓는다."""
    done, pairs = Compared(), []
    for sort in (lambda i: (i.key, " ".join(i.source.split())), lambda i: i.key):
        waiting = defaultdict(list)
        for issue in sorted(old, key=lambda i: -i.line):
            waiting[sort(issue)].append(issue)
        rest = []
        for issue in sorted(now, key=lambda i: i.line):
            same = waiting[sort(issue)]
            if same:
                pairs.append((same.pop(), issue))
            else:
                rest.append(issue)
        old, now = [i for issues in waiting.values() for i in issues], rest
    order = lambda i: (SEVERITY_ORDER.index(i.severity), i.line)  # noqa: E731
    done.gone, done.new, done.left = sorted(old, key=order), sorted(now, key=order), sorted(pairs, key=lambda p: order(p[1]))
    return done


def register(app):
    @app.route("/code/compare", methods=["GET", "POST"])
    def code_compare():
        before, now, lang = (request.form.get(name, "") for name in ("before", "now", "lang"))
        sample = next((t for t in TASKS if t.title in EXAMPLES and t.title == request.form.get("sample")), None)
        if sample:
            before, now, lang = sample.code, sample.solution, sample.lang
        done, error, changed_lang = None, None, ""
        if request.method == "POST":
            if not before.strip() or not now.strip():
                error = "고치기 전의 코드와 고친 코드를 모두 넣어 주세요."
            else:
                lang = lang if lang in LANGS else guess_lang(before.replace("\r\n", "\n"))
                old, new = check_code(before, "고치기 전", lang), check_code(now, "고친 뒤", lang)
                if old.error or new.error:
                    error = " ".join(f"{r.name}: {r.error}" for r in (old, new) if r.error)
                else:
                    done, changed_lang = compare(old.issues, new.issues), LANGS[lang]
        return render_template("code_compare.html", before=before, now=now, lang=request.form.get("lang", ""), langs=LANGS, lang_name=changed_lang,
                               done=done, error=error, examples=EXAMPLES, topics=TOPICS)
