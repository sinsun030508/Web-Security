"""도전 과제 해결 기록. 서버를 다시 켜면 처음부터 시작한다."""

from flask import request

SCANNER_USER_AGENT = "WebSecurityLab-Scanner"


class Missions:
    def __init__(self):
        self.solved: set[str] = set()

    def solve(self, key: str) -> None:
        # 점검 기능이 보낸 요청은 사용자가 푼 것이 아니므로 세지 않는다.
        if request.headers.get("User-Agent") != SCANNER_USER_AGENT:
            self.solved.add(key)
