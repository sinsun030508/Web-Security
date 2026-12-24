"""추가 실습 10차: GraphQL 과다 노출, 서브도메인 탈취.

GraphQL 해석기, DNS, 호스팅 서비스는 모두 흉내다. 바깥에 접속하지 않는다.
"""

import json
import re

from flask import render_template, request

from lab import lessons

PEOPLE = {
    1: {"name": "alice", "email": "alice@shop.example", "passwordHash": "연습용-해시-a1"},
    2: {"name": "admin", "email": "admin@shop.example", "passwordHash": "연습용-해시-z9"},
}
CURRENT_ID = 1
PUBLIC_FIELDS = ("name", "email")
QUERY_RE = re.compile(r"\{\s*user\s*\(\s*id\s*:\s*([0-9]{1,3})\s*\)\s*\{([A-Za-z_,\s]*)\}\s*\}")

DANGLING = "shop-event"  # DNS는 아직 가리키는데 지워 버린 호스팅 이름
NAME_RE = re.compile(r"[a-z0-9-]{1,30}")


def parse_query(text: str):
    """`{ user(id: 1) { name email } }` 모양만 알아듣는다."""
    found = QUERY_RE.fullmatch(text.strip())
    if not found:
        return None
    return int(found.group(1)), [name for name in re.split(r"[,\s]+", found.group(2)) if name]


def graphql_unsafe(text: str):
    """일부러 취약하게: 누구의 것이든, 요청한 필드를 그대로 준다. 구조 조회도 허용한다."""
    if "__schema" in text:
        return {"User": list(PEOPLE[1])}
    parsed = parse_query(text)
    if parsed is None:
        return {"error": "알아듣지 못하는 질의입니다."}
    user_id, fields = parsed
    if not fields:
        return {"error": "받고 싶은 필드를 하나 이상 적으세요."}
    user = PEOPLE.get(user_id, {})
    return {field: user[field] for field in fields if field in user}


def graphql_safe(text: str):
    """안전하게: 내 정보의 공개 필드만 주고, 구조 조회는 끈다."""
    parsed = parse_query(text)
    if parsed is None:
        return {"error": "허용하지 않는 질의입니다."}
    user_id, fields = parsed
    if not fields:
        return {"error": "받고 싶은 필드를 하나 이상 적으세요."}
    if user_id != CURRENT_ID or any(field not in PUBLIC_FIELDS for field in fields):
        return {"error": "볼 수 없는 정보입니다."}
    return {field: PEOPLE[user_id][field] for field in fields}


def visit_event_unsafe(claimed: str) -> str:
    """일부러 취약하게: DNS 기록이 남아 있어, 같은 이름을 먼저 만든 사람의 화면이 나온다."""
    if claimed == DANGLING:
        return "공격자의 화면이 old-event.shop.example 주소로 보입니다."
    return ("사이트는 만들었지만 회사 주소에는 안 나옵니다. 회사 DNS는 shop-event.pages.example을 가리키는데, "
            "그 이름은 아직 비어 있습니다.")


def visit_event_safe(claimed: str) -> str:
    """안전하게: 서비스를 지울 때 DNS 기록도 지웠으므로 무엇을 만들든 연결되지 않는다."""
    return "old-event.shop.example: 그런 주소가 없습니다(DNS 기록 삭제됨)."


def register(app, query, missions):
    def graphql(safe):
        text = request.args.get("query", "").strip()[:300]
        result = None
        if text:
            data = (graphql_safe if safe else graphql_unsafe)(text)
            result = json.dumps(data, ensure_ascii=False, indent=2)
            if not safe and data.get("passwordHash") == PEOPLE[2]["passwordHash"]:
                missions.solve("graphql")
        return render_template("graphql.html", safe=safe, query_text=text, result=result,
                               lesson=lessons.GRAPHQL)

    def takeover(safe):
        name = request.args.get("name", "").strip().lower()[:30]
        result = None
        if name:
            if NAME_RE.fullmatch(name):
                result = (visit_event_safe if safe else visit_event_unsafe)(name)
                if not safe and name == DANGLING:
                    missions.solve("takeover")
            else:
                result = "이름에는 영문 소문자, 숫자, -만 쓸 수 있습니다."
        return render_template("takeover.html", safe=safe, name=name, result=result,
                               lesson=lessons.TAKEOVER)

    for key, view in (("graphql", graphql), ("takeover", takeover)):
        app.add_url_rule(f"/vulnerable/{key}", f"vulnerable_{key}", lambda view=view: view(False))
        app.add_url_rule(f"/safe/{key}", f"safe_{key}", lambda view=view: view(True))
