"""도전 과제 해결 기록.

path를 주면 파일에 저장해, 서버를 다시 켜도 해결 기록이 남는다. 주지 않으면 메모리에만 둔다(테스트용).
"""

import json
from pathlib import Path

from flask import request

SCANNER_USER_AGENT = "WebSecurityLab-Scanner"


class Missions:
    def __init__(self, path: str | None = None):
        self.path = Path(path) if path else None
        self.solved: set[str] = set()  # 푼 실습
        self.drills: set[str] = set()  # 푼 연습 문제와 사건. "quiz/3"처럼 종류와 번호만 적는다
        if self.path and self.path.exists():
            try:
                saved = {key for key in json.loads(self.path.read_text("utf-8")) if isinstance(key, str)}
            except (ValueError, OSError, TypeError):
                saved = set()
            self.drills = {key for key in saved if "/" in key}
            self.solved = saved - self.drills

    def _save(self):
        if self.path:
            try:
                self.path.write_text(json.dumps(sorted(self.solved | self.drills), ensure_ascii=False), "utf-8")
            except OSError:
                pass

    def solve(self, key: str) -> None:
        # 점검 기능이 보낸 요청은 사용자가 푼 것이 아니므로 세지 않는다.
        if request.headers.get("User-Agent") == SCANNER_USER_AGENT:
            return
        if key not in self.solved:
            self.solved.add(key)
            self._save()

    def finish(self, kind: str, number: int) -> None:
        """연습 문제나 사건 하나를 푼 것으로 적는다. 낸 답은 남기지 않는다."""
        if (key := f"{kind}/{number}") not in self.drills:
            self.drills.add(key)
            self._save()

    def finished(self, kind: str) -> set[int]:
        """그 종류에서 푼 번호."""
        return {int(key.partition("/")[2]) for key in self.drills if key.startswith(f"{kind}/") and key.partition("/")[2].isdecimal()}

    def reset(self) -> None:
        self.solved.clear()
        self.drills.clear()
        self._save()
