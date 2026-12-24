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
        self.solved: set[str] = set()
        if self.path and self.path.exists():
            try:
                self.solved = set(json.loads(self.path.read_text("utf-8")))
            except (ValueError, OSError):
                self.solved = set()

    def _save(self):
        if self.path:
            try:
                self.path.write_text(json.dumps(sorted(self.solved), ensure_ascii=False), "utf-8")
            except OSError:
                pass

    def solve(self, key: str) -> None:
        # 점검 기능이 보낸 요청은 사용자가 푼 것이 아니므로 세지 않는다.
        if request.headers.get("User-Agent") == SCANNER_USER_AGENT:
            return
        if key not in self.solved:
            self.solved.add(key)
            self._save()

    def reset(self) -> None:
        self.solved.clear()
        self._save()
