"""오늘의 연습: 날짜로 정해지는 짧은 연습 묶음. 해결 기록은 읽기만 하고, 새로 저장하는 것은 없다."""

import random
from datetime import datetime, timedelta, timezone
from math import gcd

from flask import render_template, request, url_for

from lab.code_practice import TASKS
from lab.code_quiz import PUZZLES
from lab.deep import TOPICS
from lab.learn_path import build
from lab.trick_quiz import NAMES, QUESTIONS

KOREA = timezone(timedelta(hours=9))
DAYS = "월화수목금토일"


def pick(kind: str, size: int, day: int, turn: int) -> int:
    """섞어 둔 순서에서 그날의 번호를 고른다. 한 바퀴를 돌 때까지 같은 것이 다시 나오지 않는다."""
    order = list(range(size))
    random.Random(kind).shuffle(order)
    step = next(n for n in range(size // 2 + 1, 2 * size + 2) if gcd(n, size) == 1)  # "다른 것 고르기"도 모두 한 번씩 돈다
    return order[(day + turn * step) % size]


def pick_new(kind: str, size: int, day: int, turn: int, done) -> int:
    """그날의 순서에서 아직 안 푼 번호를 고른다. 모두 풀었으면 푼 것 가운데서 고른다. (done의 번호는 1부터)"""
    order = [pick(kind, size, day, n) for n in range(size)]
    todo = [n for n in order if n + 1 not in done] or order
    return todo[turn % len(todo)]


def choose(solved, day: int, turn: int = 0, lines=(), fixes=()) -> dict:
    """그날의 실습, 심화 편, 문제 번호(0부터). 실습은 학습 순서에서 아직 안 푼 것을 앞에서부터 준다."""
    path = [lab for _t, _w, labs, _m, _n in build(solved)[0] for lab in labs]
    todo = [lab for lab in path if lab.key not in solved]
    lab = todo[turn % len(todo)] if todo else path[pick("lab", len(path), day, turn)]
    topics = list(TOPICS)
    return {"lab": lab, "review": not todo, "deep": lab.key if lab.key in TOPICS else topics[pick("deep", len(topics), day, turn)],
            "line": pick_new("line", len(PUZZLES), day, turn, lines), "fix": pick_new("fix", len(TASKS), day, turn, fixes), "trick": pick("trick", len(QUESTIONS), day, turn)}


def register(app, missions):
    @app.get("/today")
    def today():
        now = datetime.now(KOREA)
        turn = min(max(request.args.get("turn", 0, type=int), 0), 99)
        c = choose(missions.solved, now.toordinal(), turn, missions.finished("quiz"), missions.finished("practice"))
        lab, puzzle, task = c["lab"], PUZZLES[c["line"]], TASKS[c["fix"]]
        cards = [
            ("다시 해 보기" if c["review"] else "공격해 보기", lab.title, lab.summary, f"/vulnerable/{lab.key}", "도전하기"),
            ("읽기", TOPICS[c["deep"]][0], TOPICS[c["deep"]][1], url_for("deep_topic", key=c["deep"]), "읽기"),
            ("취약한 줄 찾기", puzzle.title, "코드에서 공격할 수 있는 줄을 하나 고릅니다.", url_for("code_quiz", number=c["line"] + 1), "문제 보기"),
            ("고쳐 보기", task.title, task.story, url_for("code_practice", number=c["fix"] + 1), "고치기"),
            ("속임수 가려내기", f"{c['trick'] + 1}번 문제", NAMES[QUESTIONS[c["trick"]][0]][0], url_for("trick_quiz") + f"#q{c['trick'] + 1}", "문제 보기"),
        ]
        return render_template("today.html", cards=cards, turn=turn, date=f"{now.month}월 {now.day}일 {DAYS[now.weekday()]}요일", review=c["review"])
