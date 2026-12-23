# 웹 보안 실습 사이트

SQL 인젝션과 XSS를 내 컴퓨터에서 안전하게 연습하는 사이트입니다. 기능마다 취약한 버전과 고친 버전이 있어 결과를 비교할 수 있습니다.

> 일부러 취약하게 만든 코드입니다. 인터넷에 공개된 서버에 올리지 마세요. 여기서 배운 공격은 본인 소유이거나 허락받은 사이트에서만 시험하세요.

## 실행 (Windows PowerShell)

Python 3.10 이상이 필요합니다.

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m lab
```

브라우저에서 <http://127.0.0.1:5000>을 엽니다. 끝낼 때는 `Ctrl+C`를 누릅니다.

macOS와 Linux에서는 `py` 대신 `python3`, `.venv\Scripts\python` 대신 `.venv/bin/python`을 씁니다.

## 실습 내용

| 주제 | 넣어 볼 입력 | 취약한 이유 | 고친 방법 |
| --- | --- | --- | --- |
| SQL 인젝션 (로그인) | 아이디에 `admin' --` | 입력값을 SQL에 이어 붙임 | `?` 파라미터 사용, 비밀번호 해시 저장 |
| 반사형 XSS (검색) | `<img src=x onerror=alert(1)>` | 입력값을 HTML로 출력 | 자동 이스케이프, CSP |
| 저장형 XSS (게시판) | `<img src=x onerror=alert(1)>` | 저장된 글을 HTML로 출력 | 자동 이스케이프, CSP |

코드는 [`lab/app.py`](lab/app.py)와 [`lab/templates`](lab/templates)에 있습니다.

## 테스트

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```
