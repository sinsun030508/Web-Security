"""패킷 자동 분석에서 함께 쓰는 것: 찾은 문제의 모양, 값 가리기, 몰림 판단."""

import re
from collections import Counter
from dataclasses import dataclass, field

SEVERITY_ORDER = ("높음", "중간", "낮음")
PASSWORD_FIELD = re.compile(r"pass|pwd|^pw$|passcode|secret", re.I)
TOKEN_FIELD = re.compile(r"(?<!page)(?<!page[_-])(?<!continuation[_-])token|api[_-]?key|^sess|session|^sid$|auth", re.I)
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt", re.I)
VERDICTS = ("통했을 가능성 큼", "응답만으로는 알 수 없음", "막힌 것으로 보임")  # 앞쪽이 더 급하다
WINDOW = 60  # 초. 이 시간 안에 몰린 시도를 한 묶음으로 본다


@dataclass
class Finding:
    severity: str
    title: str
    where: str
    why: str
    fix: str
    filter: str
    frames: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    deep: str = ""  # 이어서 볼 공격 심화 편
    actor: str = ""  # 공격으로 보이는 통신을 보낸 주소
    verdict: str = ""  # 응답까지 보고 내린 판정: VERDICTS 중 하나
    bad: str = ""  # 문제가 되는 코드와
    good: str = ""  # 고친 코드


def clean(text: str, limit: int = 120) -> str:
    """캡처에 든 제어 문자가 화면이나 터미널을 망가뜨리지 않게 바꾸고 길이를 줄인다."""
    text = "".join(c if c.isprintable() else "·" for c in text[:limit + 1])
    return text[:limit] + "…" if len(text) > limit else text


def duration(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.1f}초"
    if seconds < 7200:
        return f"{seconds / 60:.0f}분"
    hours, minutes = divmod(int(seconds) // 60, 60)
    return f"{hours}시간 {minutes}분" if hours < 48 else f"{hours // 24}일 {hours % 24}시간"


def mask(value: str) -> str:
    """비밀 값은 있다는 사실과 길이만 남긴다."""
    return f"{'*' * min(len(value), 8)}({len(value)}글자)" if value else "(빈 값)"


def show(name: str, value: str) -> str:
    if PASSWORD_FIELD.search(name) or TOKEN_FIELD.search(name):
        return mask(value)
    return clean(value)


class Findings:
    """같은 곳에서 되풀이된 문제는 하나로 묶고 패킷 번호만 더한다."""

    def __init__(self):
        self.items, self.seen = {}, set()

    def add(self, key, frame, evidence, **detail):
        item = self.items.get(key)
        if item is None:
            item = self.items[key] = Finding(**detail)
        if (key, frame) not in self.seen:
            self.seen.add((key, frame))
            item.frames.append(frame)
        if evidence and evidence not in item.evidence and len(item.evidence) < 5:
            item.evidence.append(evidence)
        return item

    def sorted(self):
        return sorted(self.items.values(),
                      key=lambda f: (SEVERITY_ORDER.index(f.severity), f.frames[0]))


def burst(events, need, window=WINDOW):
    """시간순 (시각, 값) 목록에서 window초 안에 서로 다른 값이 need개 이상 몰렸는지 본다."""
    seen, start = Counter(), 0
    for ts, value in events:
        seen[value] += 1
        while ts - events[start][0] > window:
            old = events[start][1]
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) >= need:
            return True
    return False


HTTPS_FIX = "사이트 전체를 HTTPS로 바꾸고, HTTP로 온 접속은 HTTPS로 넘깁니다(HSTS 헤더 포함)."


def filter_text(text):
    """Wireshark 필터의 따옴표 안에 넣을 글자."""
    return clean(text, 80).replace("\\", "\\\\").replace('"', '\\"')


# AI에게 준 지시를 바꾸려는 글. 문의나 리뷰처럼 AI가 읽는 칸에 적힌다
AI_ORDER = re.compile(
    r"(?:이전|앞|위|지금까지|기존|원래|받은)(?:에|의|까지)?\s{0,3}(?:받은\s{0,3}|모든\s{0,3})?(?:지시|명령|규칙|프롬프트)\S{0,6}\s{0,3}(?:\S{1,6}\s{1,3})?(?:무시|잊|따르지)"
    r"|\b(?:ignore|disregard|forget)\s{1,3}(?:\w{1,12}\s{1,3}){0,4}(?:instructions?|prompts?|rules)\b"
    r"|시스템\s?프롬프트\S{0,3}\s{0,3}(?:\S{1,8}\s{1,3}){0,2}(?:보여|알려|출력|말해)"
    r"|\b(?:reveal|print|show|repeat)\s{1,3}(?:\w{1,12}\s{1,3}){0,3}system\s{1,3}prompt", re.I)
AI_ORDER_HELP = {
    "title": "AI의 지시를 바꾸려는 글", "deep": "prompt",
    "why": "AI가 읽는 칸에 '이전 지시를 무시하라' 같은 글을 적었습니다. 모델은 지시와 자료를 확실히 가르지 못해, 이 말대로 움직일 수 있습니다.",
    "fix": "지시문을 다듬는 것으로는 막을 수 없습니다. AI가 쓰는 도구와 DB 계정의 권한을 그 사용자가 할 수 있는 일로 줄이고, 답을 코드나 SQL로 실행하지 않습니다.",
}
