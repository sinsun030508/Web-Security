"""종합 모의 시험: 세 문제집에서 스무 문제를 섞어 낸다. 번호가 같으면 문제도 같고, 답은 주소에만 담기며 저장하지 않는다."""

import random

from flask import abort, redirect, render_template, request, url_for

from lab import code_quiz, lessons, quiz, trick_quiz
from lab.code_check import LANGS
from lab.deep import TOPICS
from lab.learn import OWASP, PRIMARY
from lab.search import TOOLS

SHARE = [("quiz", 9, quiz.QUESTIONS), ("line", 6, code_quiz.PUZZLES), ("trick", 5, trick_quiz.QUESTIONS)]  # (문제집, 낼 개수, 문제)
LAST = 999
NAMES = {name.split()[0]: name.partition(" ")[2] for name, *_rest in OWASP}
TOOL_NAMES = {end: name for name, end, *_rest in TOOLS}
LABS = {lab.key: lab for lab in lessons.LABS}


def paper(number: int) -> list[tuple[str, int]]:
    """시험지: [(문제집, 그 안의 번호)]"""
    dice = random.Random(f"exam-{number}")
    picked = [(kind, i) for kind, count, items in SHARE for i in dice.sample(range(len(items)), count)]
    dice.shuffle(picked)
    return picked


def ask(kind, i) -> dict:
    """답을 빼고 문제만."""
    if kind == "quiz":
        text, options = quiz.QUESTIONS[i][:2]
        return {"kind": "까닭 고르기", "text": text, "options": [(str(n), o) for n, o in enumerate(options)]}
    if kind == "line":
        puzzle = code_quiz.PUZZLES[i]
        rows = puzzle.code.rstrip("\n").split("\n")
        return {"kind": "취약한 줄 찾기", "text": f"공격할 수 있는 줄은 어디인가요? ({LANGS[puzzle.lang]}, {puzzle.title})", "rows": [(str(n), row) for n, row in enumerate(rows, 1)]}
    name, shown, data = trick_quiz.QUESTIONS[i][:3]
    return {"kind": "속임수 가려내기", "text": trick_quiz.NAMES[name][0], "example": shown + (f"\n내용의 시작: {data[:5].hex(' ').upper()}" if data else ""), "options": [("ok", "괜찮다"), ("risky", "위험하다")]}


def answer(kind, i) -> dict:
    """맞는 답, 해설, 주제, 다시 볼 곳."""
    if kind == "quiz":
        _text, options, right, why, target = quiz.QUESTIONS[i]
        lab = LABS.get(target) if isinstance(target, str) else None
        topic = NAMES[PRIMARY[lab.key]] if lab else "그 밖의 기초"
        links = [(lab.title, f"/vulnerable/{lab.key}")] if lab else [target] if target else []
        return {"right": {str(right)}, "answer": options[right], "why": why, "topic": topic, "links": links}
    if kind == "line":
        puzzle = code_quiz.PUZZLES[i]
        issues = code_quiz.answers(puzzle)
        deep = next((x.deep for x in issues if x.deep), "")
        links = [(TOPICS[deep][0], url_for("deep_topic", key=deep))] if deep else [("이 문제 다시 풀기", url_for("code_quiz", number=i + 1))]
        return {"right": {str(x.line) for x in issues}, "answer": ", ".join(f"{n}행" for n in sorted({x.line for x in issues})), "why": f"{issues[0].title}. {puzzle.trap}",
                "topic": NAMES.get(TOPICS[deep][3], "그 밖의 기초") if deep else "안전한 설정", "links": links}
    name, _shown, _data, risky, why = trick_quiz.QUESTIONS[i]
    return {"right": {"risky" if risky else "ok"}, "answer": "위험하다" if risky else "괜찮다", "why": why, "topic": "속임수 알아보기", "links": [(TOOL_NAMES[trick_quiz.NAMES[name][1]], url_for(trick_quiz.NAMES[name][1]))]}


def register(app):
    @app.get("/exam")
    def exam_start():
        wanted = request.args.get("number", "").strip()
        if wanted.isdecimal() and len(wanted) < 6 and 1 <= int(wanted) <= LAST:
            return redirect(url_for("exam", number=int(wanted)))
        return render_template("exam_start.html", last=LAST, fresh=random.randint(1, LAST), size=sum(count for _k, count, _i in SHARE), wrong=bool(wanted))

    @app.get("/exam/<int:number>")
    def exam(number):
        if not 1 <= number <= LAST:
            abort(404)
        done, items, topics = request.args.get("done") == "1", [], {}
        for n, (kind, i) in enumerate(paper(number)):
            item = {**ask(kind, i), "picked": request.args.get(f"a{n}", "")[:10]}
            if done:
                item |= answer(kind, i)
                item["ok"] = item["picked"] in item["right"]
                row = topics.setdefault(item["topic"], [0, 0, []])
                row[0] += item["ok"]
                row[1] += 1
                row[2] += [link for link in item["links"] if not item["ok"] and link not in row[2]]
            items.append(item)
        rows = sorted(((name, *row) for name, row in topics.items()), key=lambda r: (r[1] / r[2], -r[2]))
        return render_template("exam.html", number=number, items=items, done=done, topics=rows, score=sum(i.get("ok", False) for i in items), following=number % LAST + 1)
