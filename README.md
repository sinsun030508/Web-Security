# 웹 보안 실습 사이트

여러 가지 웹 공격을 내 컴퓨터에서 안전하게 연습하는 사이트입니다. 실습마다 취약한 버전과 고친 버전이 있고, 페이지마다 도전 과제, 힌트, 문제가 되는 코드와 해설, 고친 코드를 함께 보여 줍니다. 사이트 주소를 넣으면 취약점을 찾아 주는 점검 기능도 있습니다.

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

## 실습 목록

첫 페이지에서 난이도와 해결 현황을 보고 고를 수 있습니다. 각 실습은 도전 과제를 성공시키면 "해결"로 표시됩니다.

| 실습 | 난이도 | 공격 |
| --- | --- | --- |
| SQL 인젝션: 로그인 뚫기 | 초급 | 아이디에 `admin' --` |
| 반사형 XSS: 검색 | 초급 | `<img src=x onerror=alert(1)>` |
| 저장형 XSS: 게시판 | 초급 | 글에 `<img src=x onerror=alert(1)>` |
| 접근 제어: 남의 주문 보기(IDOR) | 초급 | 주문 번호를 `1002`로 바꾸기 |
| 비밀번호 대입 | 초급 | 흔한 비밀번호 자동 대입 |
| 가짜 링크(오픈 리다이렉트) | 초급 | `next`에 외부 주소 넣기 |
| 필터 우회: GET과 POST | 중급 | `' OR 1=1 --`를 POST로 전송 |
| XSS: 금지어 필터 뚫기 | 중급 | `<svg onload=alert(1)>` |
| 쿠키 조작: 관리자 되기 | 중급 | 쿠키 `role`을 `admin`으로 |
| 경로 조작: 숨은 파일 읽기 | 중급 | `../secret/config.txt` |
| CSRF: 나도 모르게 이메일 바뀌기 | 중급 | 공격자 사이트의 숨은 폼 |
| SQL 인젝션: 다른 표 데이터 빼내기(UNION) | 고급 | `' UNION SELECT ... --` |
| 명령어 주입(시뮬레이션) | 고급 | `127.0.0.1; whoami` |
| SSRF(시뮬레이션) | 고급 | `http://169.254.169.254/secret` |
| 권한 상승(mass assignment) | 중급 | 요청에 `role=admin` 추가 |
| 추측 가능한 세션 토큰 | 중급 | 세션 번호 ±1 조회 |
| 파일 업로드 취약점 | 중급 | `.html`에 `<script>` 넣어 업로드 |
| 클릭재킹 | 초급 | 시연 페이지에서 iframe 비교 |
| 블라인드 SQL 인젝션 | 고급 | `admin' AND substr(password,1,1)='S' --` |
| 템플릿 인젝션(SSTI, 샌드박스) | 고급 | `{{7*7}}` → 49 |
| 가격 조작 | 초급 | 숨은 `price` 값을 작게 변경 |
| JWT 검증 누락 | 고급 | role을 admin으로 바꾼 토큰 위조 |
| XXE(XML 외부 개체) | 고급 | `<!ENTITY xxe SYSTEM "file:///...">` |
| CORS 설정 실수 | 중급 | Origin을 `https://evil.example`로 |
| NoSQL 인젝션 | 중급 | `pw`에 `{"$ne": ""}` |
| 재설정 링크 변조 | 중급 | Host를 `evil.example`로 |
| HTTP 헤더 주입 | 고급 | `ko%0d%0aSet-Cookie: admin=1` |
| 쿠폰 중복 사용(경쟁 상태) | 고급 | 요청 여러 개를 동시에 |
| 안전하지 않은 역직렬화 | 고급 | `__type__`을 `Command`로 |
| 세션 고정 | 중급 | 심은 ID로 로그인 뒤 접속 |
| 약한 비밀번호 저장 | 중급 | 흔한 비밀번호로 해시 맞히기 |
| 오류 메시지 정보 노출 | 초급 | 상품 번호에 `abc` |
| CSV 수식 주입 | 중급 | 이름에 `=1+1` |
| 로그 위조 | 중급 | 아이디에 `%0a`와 가짜 기록 |
| 2단계 인증 우회 | 중급 | `/mypage`로 바로 가기 |
| 웹 캐시 속이기 | 고급 | `/account/photo.css` |
| GraphQL 과다 노출 | 중급 | `{ user(id: 2) { passwordHash } }` |
| 서브도메인 탈취 | 고급 | 이름 `shop-event` |
| 파라미터 중복 | 중급 | `to=alice-savings&to=mallory` |
| Zip Slip | 고급 | 이름 `../app.py` |
| 계정 존재 확인 | 초급 | 답이 다른 아이디 찾기 |
| 탭내빙 | 초급 | `window.opener.location = "https://..."` |
| LDAP 인젝션 | 중급 | 비밀번호에 `*` |
| 프롬프트 인젝션 | 중급 | 리뷰에 AI에게 하는 지시 넣기 |
| 예측 가능한 세션 번호 | 초급 | `sess-1041` |
| 경로 우회 | 중급 | `/Admin` 또는 `//admin` |
| JWT 약한 비밀키 | 고급 | 키 `changeme`, role `admin` |
| 유니코드 우회 | 중급 | 전각 글자 `ａｄｍｉｎ` |
| 메일 헤더 주입 | 중급 | `hi%0d%0aBcc: me@evil.example` |
| 웹소켓 가로채기 | 고급 | Origin `https://evil.example` |
| XPath 인젝션 | 중급 | 비밀번호 `' or '1'='1` |
| postMessage 검증 누락 | 고급 | `https://pay.example.evil.example` |
| 로그아웃 후 세션 | 초급 | 복사해 둔 쿠키 다시 보내기 |
| Referer 유출 | 중급 | 이미지 `https://evil.example/pixel.png` |
| 2차 SQL 인젝션 | 고급 | `admin' --`로 가입 |
| 웹 캐시 오염 | 고급 | `X-Forwarded-Host: evil.example` |
| HTTP 요청 밀수 | 고급 | chunked 본문 끝 뒤에 `GET /admin` |
| 프로토타입 오염 | 고급 | `{"__proto__": {"isAdmin": true}}` |
| OAuth 리다이렉트 우회 | 고급 | `https://app.example.evil.example/` |
| 타이밍 공격 | 고급 | 시간이 긴 숫자를 자리마다 찾기 |
| IP 위조로 시도 제한 우회 | 중급 | `X-Forwarded-For`에 다른 주소 |
| ReDoS | 고급 | `a` 24개 뒤에 `!` |
| SSRF 차단 우회 | 고급 | `127.1` |
| 메서드 재정의 | 중급 | `POST` + `_method=DELETE` |

## 기능

모든 기능은 내 컴퓨터 안에서만 움직입니다. 올린 파일과 붙여 넣은 값은 저장하지 않고, 비밀번호와 토큰은 가려서 보여 주며, 만들어 준 명령과 설정은 보여 주기만 합니다.

### 배우고 연습하기

| 화면 | 하는 일 |
| --- | --- |
| 오늘의 연습 (`/today`) | 아직 안 푼 것을 날마다 하나씩 골라 줍니다. |
| 학습 순서 (`/path`) | 실습을 주제별 단계로 묶고, 어디까지 했는지 보여 줍니다. |
| 공격 심화 (`/deep`) | 공격 59가지의 원리, 유형, 실제 피해, 막는 법을 설명합니다. |
| 자가 점검 퀴즈 (`/quiz`) | 실습에서 배운 까닭을 묻는 객관식 문제입니다. |
| 종합 모의 시험 (`/exam`) | 문제집에서 20문제를 섞어 내고, 약한 주제와 다시 볼 곳을 알려 줍니다. |
| 내 코드의 주소 목록 (`/code/routes`) | 코드에서 주소를 모두 뽑아 로그인 확인이 보이지 않는 곳부터 보여 줍니다. 접속 기록을 함께 넣으면 그 주소를 누가 불렀는지 견주고, 정말 막히는지 보는 테스트 코드도 만듭니다. nginx에서만 막은 주소와, 옛 코드와 견주어 확인이 사라진 주소도 찾습니다. |
| 취약한 줄 찾기 (`/code/quiz`) | 짧은 코드 47개에서 문제가 되는 줄을 고릅니다. |
| 직접 고쳐 보기 (`/code/practice`) | 취약한 코드와 설정 55개를 고쳐 내면 채점합니다. 낸 코드는 실행하지 않습니다. |
| 한 줄 정리 (`/code/cards`) | 문제마다 까닭, 막는 법, 언어별로 고친 코드, 고쳤는지 확인하는 테스트를 찾아봅니다. |
| 속임수 가려내기 (`/tools/quiz`) | 주소, 파일, 쿠키, 명령 가운데 위험한 것을 골라냅니다. |
| 사고 조사 연습 (`/tools/case`) | 단서를 모아 [사건 43개](#사고-조사-연습)를 풉니다. |
| 패킷 분석 도전 (`/packets/challenge`) | 캡처 네 개를 Wireshark로 열어 직접 답을 찾습니다. |
| 학습 자료 | HTTP 기초, 용어 사전, OWASP Top 10, 공격과 방어 치트시트, Wireshark 튜토리얼이 있습니다. |

푼 것은 `instance/progress.json`에 저장됩니다. 첫 페이지의 "해결 기록 지우기"로 처음부터 다시 할 수 있습니다.

### 사이트와 코드 살펴보기

| 화면 | 하는 일 |
| --- | --- |
| 취약점 점검 (`/scan`) | 내 컴퓨터(127.0.0.1)의 주소를 검사해 문제와 고치는 법을 보여 주고, 보고서를 만듭니다. |
| 페이지 분석 (`/page`) | HTML의 폼, 스크립트, 링크, 헤더를 정리하고 문제가 있는 줄을 보여 줍니다. 다른 사이트는 소스를 붙여 넣습니다. |
| [서버 코드 검사](#서버-코드-검사) (`/code`) | 코드와 설정 파일을 읽고 문제가 되는 줄, 까닭, 고친 코드를 보여 줍니다. |
| 고치기 전과 뒤 견주기 (`/code/compare`) | 없어진 문제, 남은 문제, 새로 생긴 문제를 나눕니다. |
| 내 사이트 점검표 (`/tools/checklist`) | 사이트의 기능을 고르면 확인할 것을 모아 줍니다. |
| 보안 설정 만들기 (`/harden`) | nginx, Apache, Caddy, Flask, Django, Express의 보안 설정을 만듭니다. |

### 기록과 패킷에서 흔적 찾기

| 화면 | 하는 일 |
| --- | --- |
| [패킷 자동 분석](#패킷-자동-분석) (`/packets/auto`) | `.pcap`, `.pcapng`, `.har`에서 공격과 새어 나간 값을 찾습니다. |
| 필터 만들기 (`/packets/filters`) | 조건을 고르면 Wireshark 필터를 만듭니다. |
| 접속 기록 분석 (`/logs/file`) | nginx, Apache, IIS, AWS, 파이썬 개발 서버의 접속 기록에서 공격과 새어 나간 파일을 찾습니다. |
| 메일 서버 기록 (`/logs/mail`) | Postfix와 Dovecot의 기록에서 비밀번호 대입, 빼앗긴 계정이 보낸 메일, 열린 서버를 찾습니다. |
| 데이터베이스 기록 (`/logs/database`) | PostgreSQL과 MySQL의 기록에서 인젝션이 닿은 흔적과 통째로 읽거나 지운 표를 찾습니다. |
| DNS 질의 기록 (`/logs/dns`) | Pi-hole, dnsmasq, BIND, Unbound의 기록에서 이름에 실어 내보낸 자료와 무작위 이름을 찾습니다. |
| GitHub와 쿠버네티스 감사 기록 (`/logs/audit`) | 공개로 바뀐 저장소, 꺼진 보호 규칙, 새 배포 키, 읽힌 비밀, 파드 안에서 실행한 명령, 이름 없는 요청을 찾습니다. |
| 실행한 프로그램의 기록 (`/logs/run`) | 리눅스 auditd와 윈도우 이벤트(4688, 4104)에서 웹 서버가 띄운 셸, 받아서 바로 실행한 것, 직접 고친 계정 파일을 찾습니다. |
| 내 앱의 기록 (`/logs/app`) | 내가 만든 앱이 남긴 줄에서 비밀번호 대입, 번호를 올려 가며 본 정보, 스스로 바꾼 권한, 가짜 줄을 찾습니다. |
| 기록 준비 안내 (`/logs/ready`) | 사고가 나기 전에 켜 둘 기록과 설정, 보관 기간, 그 기록만으로 모르는 것을 보여 줍니다. |
| 웹 방화벽 기록 (`/logs/waf`) | ModSecurity의 오류 기록과 감사 기록에서 적기만 한 공격, 막힌 뒤 지나간 요청, 멀쩡한 손님을 막은 규칙을 찾습니다. |
| 방화벽 기록 (`/logs/firewall`) | ufw, AWS VPC 흐름 기록, 윈도우의 기록에서 막히다가 통과한 접속과 수상하게 나간 접속을 찾습니다. |
| 서버 로그인 기록 (`/logs/login`) | 리눅스와 윈도우의 로그인 기록에서 비밀번호 대입과 들어온 뒤에 한 일을 찾습니다. |
| 클라우드 활동 기록 (`/logs/cloud`) | AWS CloudTrail에서 훔친 열쇠, 새 관리자, 꺼진 기록, 공개된 저장소를 찾습니다. |
| 여러 기록 함께 보기 (`/logs/together`) | 여러 기록에서 같은 주소가 한 일을 시간표 하나로 합칩니다. `docker compose logs`의 결과는 컨테이너마다 나눕니다. |
| 공격 탐지 로그 (`/logs`) | 이 실습 사이트에 들어온 공격 모양의 요청을 보여 줍니다. |

### 하나씩 살펴보는 도구

| 화면 | 하는 일 |
| --- | --- |
| 무엇이든 살펴보기 (`/tools/any`) | 넣은 것의 종류를 알아보고 맞는 도구로 이어 줍니다. |
| 페이로드 도구 (`/tools`) | 문자열을 URL, Base64, HTML 엔티티, 해시로 바꿉니다. |
| 주소 (`/tools/url`) | 링크를 열지 않고 진짜로 가는 곳과 속이는 모양을 보여 줍니다. |
| 의심스러운 메일 (`/tools/mail`) | 보낸 사람 속이기, 가짜 링크, 위장한 첨부 파일을 찾습니다. |
| 토큰과 쿠키 (`/tools/token`) | JWT와 로그인 쿠키의 내용과 설정을 살펴봅니다. |
| 비밀번호와 해시 (`/tools/password`) | 얼마나 쉽게 맞힐 수 있는지, 해시 설정이 안전한지 봅니다. |
| 요청 (`/tools/request`) | HTTP 요청이나 curl 명령의 부분마다 뜻을 풀이합니다. |
| 응답 헤더 (`/tools/headers`) | 빠진 보안 설정과 고친 모양을 보여 줍니다. |
| 인증서 (`/tools/cert`) | 기간, 쓸 수 있는 주소, 키의 세기를 풀이합니다. |
| 정규식 (`/tools/regex`) | 짧은 글로 서버를 멈추게 하는 정규식을 찾습니다. |
| 파일 (`/tools/file`) | 진짜 종류, 사진의 위치 정보, 문서의 매크로를 찾습니다. |
| 확장 프로그램 (`/tools/extension`) | 브라우저 확장 프로그램의 권한을 풀이하고, 쿠키나 비밀번호를 내보내는 코드를 찾습니다. |
| 도메인 설정 (`/tools/dns`) | SPF, DKIM, DMARC, CAA, CNAME의 빈틈을 찾습니다. |
| 계정 목록 (`/tools/accounts`) | 오래 쓰지 않은 관리자, 옛 도메인의 메일, 2단계 인증이 꺼진 계정을 찾습니다. |
| 스크립트 지문 (`/tools/integrity`) | 다른 사이트의 스크립트가 바뀌면 실행되지 않게 할 `integrity` 값을 만들고 확인합니다. |
| security.txt (`/tools/securitytxt`) | 취약점을 알릴 곳을 적는 파일을 만들고 살펴봅니다. |
| 열린 포트 (`/tools/ports`) | `ss`, `netstat`, `nmap` 등의 결과에서 위험한 포트를 찾습니다. |
| 수상한 명령 (`/tools/command`) | 붙여 넣으라는 명령이 무엇을 하는지 실행하지 않고 읽습니다. |
| 저절로 실행되는 것 (`/tools/startup`) | 자동 실행, 예약 작업, 서비스 목록에서 낯선 것을 찾습니다. |
| 방화벽 규칙 (`/tools/firewall`) | iptables, nftables, ufw, AWS 보안 그룹, 윈도우의 규칙을 차례대로 따라가 인터넷에서 닿는 포트를 찾습니다. |
| 도커 (`/tools/container`) | `docker inspect`와 `docker history`의 결과에서 너무 넓은 권한, 바깥에 연 데이터베이스, 이미지에 남은 비밀 값을 찾습니다. `docker save`로 만든 파일이면 지운 파일과 알려진 취약점이 있는 라이브러리까지 봅니다. |
| 서버 권한 (`/tools/perm`) | 누구나 고치는 파일, 낯선 SUID, 넓은 sudo 규칙을 찾습니다. |
| 달라진 것 (`/tools/changes`) | 멀쩡할 때의 목록과 지금 목록을 견줍니다. |
| 취약점 보고서 쓰기 (`/tools/report`) | 찾은 문제를 받는 사람이 바로 따라 해 볼 수 있는 글로 정리합니다. |
| 취약점 점수 풀이 (`/tools/cvss`) | CVSS 3.1 벡터를 풀이하고 점수를 계산합니다. |
| 사고 대응 순서 (`/tools/respond`) | 무슨 일이 있었는지 고르면 할 일을 차례로 보여 줍니다. |

## 서버 코드 검사

코드를 붙여 넣거나, 파일이나 폴더를 압축한 `.zip`을 올립니다. 실행하지 않고 읽기만 합니다. 파이썬은 문법 트리로 입력값의 흐름을 따라가고, 나머지는 함수에 넘기는 값의 모양으로 찾습니다.

| 종류 | 읽는 것 |
| --- | --- |
| 서버 언어 | 파이썬(Flask, FastAPI, Django), 자바스크립트(Node, Next.js, NestJS), PHP(라라벨), 자바(스프링, MyBatis), Go, C#, 루비(Rails), 러스트, C와 C++ |
| 화면 | React, Vue, Svelte, Angular, HTML 템플릿(Jinja, Django, ERB, Blade, Thymeleaf) |
| 모바일 앱 | 코틀린, 안드로이드 매니페스트, 스위프트, Info.plist |
| 서버와 배포 설정 | nginx, Apache, 스프링 설정, Docker, GitHub Actions, GitLab CI, Jenkins, Ansible, 쿠버네티스, Terraform, AWS 권한 정책 |
| 데이터와 API | SQL(Supabase, PostgreSQL, MySQL, SQL Server), Firebase 규칙, GraphQL, OpenAPI |
| 스크립트와 라이브러리 목록 | 셸, PowerShell, requirements.txt, package.json, go.mod, composer.json, Gemfile, pom.xml, build.gradle 등 |

프로젝트 폴더를 통째로 검사하거나, 예전 커밋이나 도커 이미지에 남은 비밀번호와 키를 찾을 수도 있습니다.

```powershell
.venv\Scripts\python -m lab.code_check C:\내프로젝트 --out 보고서.txt
.venv\Scripts\python -m lab.code_history C:\내프로젝트
.venv\Scripts\python -m lab.image_file 이미지.tar
```

| 붙이는 말 | 하는 일 |
| --- | --- |
| `--json 파일` | 찾은 문제를 파일에 적어 둡니다. |
| `--baseline 파일` | 적어 둔 것과 견줘 새로 생긴 문제만 보여 줍니다. |
| `--fail-on high` | 높은 문제가 있으면 2로 끝나, 커밋 전 확인에 쓸 수 있습니다. |

## 패킷 자동 분석

캡처 파일을 올리면 암호화 없이 지나간 비밀번호, 공격 문자열, 비밀번호 대입, 포트 스캔, ARP 스푸핑 등을 찾아 패킷 번호, Wireshark 필터, 막는 법과 함께 보여 줍니다. 응답까지 보고 공격이 통했는지도 판정합니다.

- **바로 캡처:** Wireshark가 설치돼 있으면 버튼 한 번으로 이 실습 사이트의 통신을 캡처합니다. 루프백의 실습 사이트 포트만 봅니다.
- **HTTPS:** 내 브라우저가 남긴 TLS 키 기록(`SSLKEYLOGFILE`)을 함께 넣으면 풀어서 분석합니다. 사이트를 HTTPS로 켜려면 `.venv\Scripts\python -m lab --https`를 실행하고 <https://127.0.0.1:5443>을 엽니다.
- **이어서 할 수 있는 것:** 두 보고서 비교, 방화벽과 Suricata 규칙 만들기, 캡처에 담긴 페이지와 파일 살펴보기.
- **brotli로 압축된 응답:** `pip install brotli`를 하면 읽습니다. zstd는 파이썬 3.14부터 그냥 읽습니다.

```powershell
.venv\Scripts\python -m lab.pcap_auto 내캡처.pcapng
.venv\Scripts\python -m lab.pcap_auto --live 30 --out 보고서.txt
.venv\Scripts\python -m lab.pcap_auto --watch C:\캡처폴더
.venv\Scripts\python -m lab.log_check access.log
```

`--watch`는 폴더에 새 캡처 파일이 생길 때마다 옆에 `이름.report.txt`를 만듭니다. 마지막 줄은 접속 기록을 분석하는 명령입니다.

Wireshark 튜토리얼에서 쓰는 연습용 캡처는 [`lab/captures/sample-login.pcap`](lab/captures/sample-login.pcap)에 있습니다. 모두 가짜 패킷입니다.

## 사고 조사 연습

| 번호 | 사건 | 밝혀낼 것 |
| --- | --- | --- |
| 1 | 관리자에게 온 메일 | 가짜 메일 하나로 쇼핑몰이 뚫린 길 |
| 2 | 남의 주문을 본 회원 | 주문 번호 바꾸기와 토큰 위조 |
| 3 | 후기에 숨은 스크립트 | 패킷 파일에서 훔친 쿠키의 행방 |
| 4 | 한 번에 맞힌 비밀번호 | 새어 나간 비밀번호로 서버에 들어온 길 |
| 5 | 로봇이 아닙니다 | 가짜 로봇 확인 화면에 속은 직원의 컴퓨터 |
| 6 | 청소했는데 다시 | 청소가 덜 끝난 서버에 남은 뒷문 |
| 7 | 한 글자 차이 | 철자를 잘못 적은 라이브러리 |
| 8 | 열려 있던 저장소 | 모두에게 열린 클라우드 저장소 |
| 9 | 갑자기 늘어난 요금 | 클라우드 요금이 갑자기 늘어난 까닭 |
| 10 | 파일에 적지 않은 비밀번호 | 적어 두지 않은 데이터베이스 비밀번호가 새어 나간 길 |
| 11 | 우리 도메인의 낯선 페이지 | 2단계 인증이 뚫리지 않았는데 관리자 화면이 열린 까닭 |
| 12 | 사라진 적립금 | 앱에서 로그인한 회원의 적립금이 사라진 까닭 |
| 13 | 스스로 관리자가 된 회원 | 관리자만 보는 응모자 목록이 새어 나간 길 |
| 14 | 만든 적 없는 버전 | 만든 적 없는 버전의 라이브러리가 올라간 까닭 |
| 15 | 자고 있던 직원의 로그인 | 로그인에 한 번도 실패하지 않고 비밀번호를 맞힌 까닭 |
| 16 | 횟수 제한에 걸리지 않은 로그인 | 횟수 제한에 걸리지 않고 로그인 번호를 맞힌 방법 |
| 17 | 진짜 회사가 보낸 메일 | 회사가 보낸 진짜 메일로 비밀번호를 빼앗긴 까닭 |
| 18 | 한 번만 쓸 수 있는 쿠폰 | 한 번만 쓰는 쿠폰이 여러 번 쓰인 까닭 |
| 19 | 진짜 주소로 보낸 함정 | 진짜 주소를 눌렀는데 주문 내역이 새어 나간 까닭 |
| 20 | 링크 미리 보기 | 내부 주소를 막아 둔 링크 미리 보기로 열쇠가 새어 나간 길 |
| 21 | 말을 너무 잘 듣는 도우미 | 회원 정보를 말하지 말라고 한 AI가 회원 목록을 내준 까닭 |
| 22 | 바뀐 계좌 | 거래처와 메일을 주고받다가 대금을 엉뚱한 곳에 보낸 까닭 |
| 23 | 월요일 아침, 열리지 않는 파일 | 랜섬웨어가 들어온 길과 살아남은 백업 |
| 24 | 그만둔 직원의 열쇠 | 여럿이 함께 쓰는 계정에서 누구의 열쇠였는지 가려내기 |
| 25 | 있음과 없음 | 화면에 나오지 않는 사번을 200과 404만 보고 알아낸 방법 |
| 26 | 새 주인 | 잘 쓰던 확장 프로그램이 로그인 쿠키를 내보낸 과정 |
| 27 | 들어오지 않은 돈 | 결제 회사인 척 보낸 알림(웹훅)으로 상품권을 받아 간 방법 |
| 28 | 숨긴 단추 | 화면에서만 숨긴 관리자 기능으로 적립금을 만들어 낸 과정 |
| 29 | 대문자 하나 | nginx에서만 막은 관리자 주소를 돌아서 들어온 방법 |
| 30 | 방화벽에 없는 포트 | Docker가 연 Redis에서 관리자의 세션을 읽어 간 과정 |
| 31 | 두 번 나간 카드 번호 | 결제 화면에 넣은 남의 스크립트가 바뀌어 카드 번호가 새어 나간 과정 |
| 32 | 버린 이름으로 온 편지 | 회사가 놓아준 옛 도메인으로 관리자 계정을 빼앗은 방법 |
| 33 | 그림 한 장이 든 메일 | 메일을 연 것만으로 회사 계정이 넘어간 과정 |
| 34 | 열두 번의 알림 | 2단계 인증을 켠 관리자의 계정이 넘어간 과정 |

## 코드의 위치

연습용 캡처 파일은 [`tools/make_sample_capture.py`](tools/make_sample_capture.py)로 다시 만들 수 있습니다(자동 분석용 `sample-attack.pcap`은 [`tools/make_attack_capture.py`](tools/make_attack_capture.py), 실제 네트워크를 건드리지 않고 가짜 패킷을 조립). 두 스크립트는 `scapy`가 필요하며, [`requirements-dev.txt`](requirements-dev.txt)에 들어 있습니다.

페이지에 나오는 해설은 [`lab/lessons.py`](lab/lessons.py)에, 코드는 [`lab/app.py`](lab/app.py), [`lab/more_labs.py`](lab/more_labs.py), [`lab/scan_page.py`](lab/scan_page.py), [`lab/templates`](lab/templates)에 있습니다.

> 모든 계정, 주문, 비밀 파일은 연습용 가짜 값입니다.

## 테스트

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```
