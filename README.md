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

- **취약점 점검:** 첫 페이지의 "취약점 점검"에서 사이트 주소를 넣으면 반사형 XSS, SQL 인젝션 흔적, 빠진 보안 헤더(CSP·X-Frame-Options·Referrer-Policy·Permissions-Policy 등), 쿠키 설정(HttpOnly·SameSite), 오픈 리다이렉트, CSRF 토큰 유무를 검사하고 고치는 방법을 보여 줍니다. "전체 점검"으로 모든 실습 페이지를 한 번에 검사하고, 결과를 텍스트 보고서로 내려받을 수 있습니다. 내 컴퓨터(127.0.0.1)의 주소만 검사합니다.
- **페이지 분석(/page):** 실습 사이트 주소나 HTML 소스를 넣으면 폼, 입력값, 스크립트, 링크, 보안 헤더를 정리하고, 문제가 있는 줄과 고치는 법, 입력값마다 조심할 공격을 보여 줍니다. HTML을 읽기만 하며 공격 문자열을 보내지 않습니다. 다른 사이트는 소스를 붙여 넣어 분석합니다. 응답 헤더를 함께 넣으면 CSP와 쿠키 설정도 검사합니다. 사이트 전체 지도(/page/site)와 취약·안전 페이지 비교(/page/compare)도 있습니다. 패킷 자동 분석의 대화 화면에서 캡처에 잡힌 페이지를 바로 분석할 수도 있습니다.
- **학습 자료:** HTTP 기초(요청·응답 구조, 메서드, 상태 코드, 주요 헤더, 쿠키·세션을 각 실습과 연결), 용어 사전, OWASP Top 10(2021)과 실습 연결, 공격 치트시트, 방어 치트시트 페이지가 있습니다.
- **페이로드 도구(/tools):** 입력한 문자열을 URL·Base64·HTML 엔티티·16진수·해시(md5/sha1/sha256)로 한 번에 바꿔 보여 줍니다. `<script>`가 필터를 피하려고 `%3Cscript%3E`나 `&lt;script&gt;`로 어떻게 변하는지 눈으로 확인할 수 있어 필터 우회·패킷 분석 실습에 도움이 됩니다. 순수 변환만 하며 바깥으로 아무것도 보내지 않습니다.
- **서버 코드 검사(/code):** 파이썬(Flask, FastAPI, Django)·자바스크립트(Node, Next.js, NestJS)·PHP(라라벨 포함)·자바(스프링, MyBatis 포함)·Go(Gin, Echo, Fiber 포함)·C#·루비(Rails, Sinatra) 코드와 화면 코드(React, Vue, Svelte, Angular), HTML 템플릿(Jinja, Django, ERB, Blade, Thymeleaf), application.properties와 application.yml, nginx·Apache 설정, Dockerfile·docker-compose·GitHub Actions·GitLab CI·Jenkinsfile·Ansible·쿠버네티스 YAML·Terraform 파일, AWS 권한 정책(JSON), 안드로이드 매니페스트와 iOS Info.plist, 코틀린과 안드로이드 앱 코드, 스위프트(iOS, Vapor), 러스트(Axum, Actix, Rocket), C와 C++, GraphQL 스키마와 Apollo Server 설정, 셸 스크립트, PowerShell 스크립트, API 설명서(OpenAPI, Swagger), Firebase 규칙(Firestore, Storage, Realtime Database), SQL 파일(Supabase와 PostgreSQL의 행 보안, MySQL, SQL Server), requirements.txt·package.json·.npmrc·go.mod·composer.json·Gemfile·Gemfile.lock·pom.xml·settings.xml·build.gradle·libs.versions.toml을 붙여 넣거나, 파일 또는 폴더를 압축한 `.zip`으로 올리면 SQL 인젝션, 명령어 주입, XSS, 경로 조작, 코드에 적힌 비밀 값, AI의 답을 그대로 실행하는 곳 등을 찾아 문제가 되는 줄, 까닭, 고친 코드를 보여 줍니다. 코드를 실행하지 않고 읽기만 합니다. 파이썬은 문법 트리로 입력값의 흐름을 따라가고, 나머지 언어는 함수에 넘기는 값의 모양으로 찾습니다. 프로젝트 폴더도 통째로 검사합니다. 주문이나 쪽지처럼 주인이 있는 자료를 주소의 번호만으로 찾아 주는 곳은 파이썬, Express, Rails, C#, 라라벨, 스프링에서 찾습니다. 취약한 줄 찾기(/code/quiz)에서는 짧은 코드 32개를 읽고 문제가 되는 줄을 직접 고릅니다.

  ```powershell
  .venv\Scripts\python -m lab.code_check C:\내프로젝트 --out 보고서.txt
  ```

  `--json 파일`로 찾은 문제를 적어 두고 `--baseline 파일`로 새로 생긴 것만 볼 수 있습니다. `--fail-on high`를 붙이면 높은 문제가 있을 때 2로 끝나 커밋 전 확인에 쓸 수 있습니다.

- **한 줄 정리(/code/cards):** 검사가 아는 문제마다 까닭, 막는 법, 언어별로 고친 코드를 찾아봅니다.
- **고치기 전과 뒤 견주기(/code/compare):** 두 코드를 넣으면 없어진 문제, 남은 문제, 새로 생긴 문제를 나눠 보여 줍니다.
- **직접 고쳐 보기(/code/practice):** 취약한 코드와 설정 파일 40개를 고쳐서 내면 서버 코드 검사로 채점합니다. 낸 코드는 실행하지 않습니다.
- **Git 기록 검사:** 지금은 지웠어도 예전 커밋에 남아 있는 비밀번호와 키를 찾습니다. 저장소를 읽기만 하고 값은 가려서 보여 줍니다. `.venv\Scripts\python -m lab.code_history C:\내프로젝트`
- **오늘의 연습(/today):** 안 푼 실습, 심화 편, 코드 문제, 속임수 문제를 날마다 하나씩 골라 줍니다. 새로 저장하는 것은 없습니다.
- **학습 순서(/path):** 모든 실습을 주제별 단계로 묶고, 어디까지 했는지와 다음에 할 실습을 보여 줍니다.
- **접속 기록 분석(/logs/file):** nginx, Apache, IIS, AWS(S3, CloudFront, 로드 밸런서), 파이썬 개발 서버의 접속 기록(`.gz` 포함)에서 공격 문자열, 비밀번호 대입, 숨은 페이지 찾기, 새어 나간 `.env`·백업 파일, 올린 폴더에서 실행된 스크립트를 찾고, 공격한 주소를 막는 설정을 보여 줍니다. 명령으로는 `.venv\Scripts\python -m lab.log_check access.log`입니다.
- **클라우드 활동 기록(/logs/cloud):** AWS CloudTrail 기록(JSON, `.json.gz`)에서 비밀번호를 맞히고 들어온 계정, 처음 보는 주소에서 쓴 열쇠, 새로 만든 계정과 관리자 권한, 꺼진 기록, 공개된 저장소와 열린 방화벽을 찾아 시간순으로 보여 줍니다. 올린 기록은 저장하지 않고, 되돌리는 명령은 보여 주기만 합니다.
- **보안 설정 만들기(/harden):** nginx, Apache, Caddy, Flask, Django, Express 가운데 쓰는 서버를 고르면 보안 헤더, 쿠키, 접속 제한 설정을 만들어 줍니다. 보여 주기만 하고 적용하지 않습니다.
- **공격 심화(/deep):** 한 공격을 원리부터 방어까지 자세히 설명하는 디자인된 페이지입니다. 동작 원리, 공격 유형, 단계별 예시, 실제 피해, 막는 법(취약/안전 코드 비교)을 담고 관련 실습으로 연결합니다. 현재 SQL 인젝션·XSS 두 편이 있으며 계속 추가됩니다.
- **자가 점검 퀴즈(/quiz):** 실습에서 배운 '왜'를 확인하는 10문항 객관식 퀴즈입니다. 서버에서 채점하며 각 문제의 해설과 관련 실습 링크를 보여 줍니다(자바스크립트 없이 폼으로만 동작).
- **공격 탐지 로그(/logs):** 실습 중 들어온 요청에서 공격 패턴을 찾아 기록합니다(IDS/WAF 흉내). 탐지가 왜 완전한 방어가 아닌지도 설명합니다.
- **진행 상황 저장:** 푼 도전 과제는 `instance/progress.json`에 저장되어 서버를 다시 켜도 유지됩니다. 첫 페이지에서 "해결 기록 지우기"로 초기화할 수 있습니다.
- **Wireshark 튜토리얼:** "Wireshark로 패킷 분석하기" 페이지에서 화면 구성, 표시 필터, Follow Stream, TCP 핸드셰이크, HTTP/HTTPS 비교, 공격 요청 찾기를 단계별로 다룹니다. Wireshark만 설치하면 바로 따라 할 수 있도록 연습용 캡처 파일 [`lab/captures/sample-login.pcap`](lab/captures/sample-login.pcap)을 함께 제공합니다(가짜 패킷). HTTPS로 켜려면 `.venv\Scripts\python -m lab --https`를 실행하고 <https://127.0.0.1:5443>을 엽니다.
- **패킷 자동 분석(/packets/auto):** Wireshark에서 저장한 `.pcap`·`.pcapng`나 브라우저 Network 탭에서 저장한 `.har` 파일을 올리면 암호화 없이 지나간 비밀번호·쿠키, 공격 문자열, 비밀번호 대입, 포트 스캔, ARP 스푸핑 등을 찾아 패킷 번호, Wireshark 필터, 막는 법과 함께 보여 줍니다. Wireshark가 설치돼 있으면 버튼 한 번으로 이 실습 사이트의 통신을 캡처해 바로 분석합니다(루프백의 실습 사이트 포트만). 비밀번호는 가려서 보여 주고 캡처는 저장하지 않습니다. 명령으로도 쓸 수 있습니다.

  ```powershell
  .venv\Scripts\python -m lab.pcap_auto 내캡처.pcapng
  .venv\Scripts\python -m lab.pcap_auto --live 30 --out 보고서.txt
  .venv\Scripts\python -m lab.pcap_auto --watch C:\캡처폴더
  ```

  `--watch`는 폴더를 지켜보다가 새 캡처 파일이 생기면 옆에 `이름.report.txt`를 만듭니다. 보고서는 공격자별 시간 순서와, 응답까지 보고 공격이 통했는지에 대한 판정도 보여 줍니다. 두 보고서를 비교해 고치기 전과 후를 볼 수 있고, 패킷 분석 도전(/packets/challenge)에서는 Wireshark로 직접 답을 찾습니다. 필터 만들기(/packets/filters)는 조건을 골라 Wireshark 필터를 만들어 줍니다. 내 브라우저가 남긴 TLS 키 기록(`SSLKEYLOGFILE`)을 함께 넣으면(`--keys 파일`) HTTPS 통신도 풀어서 분석합니다(HTTP/1.1과 HTTP/2). 로그인 쿠키나 비밀번호가 다른 사이트로 새는 요청도 찾습니다. brotli로 압축된 응답까지 읽으려면 `pip install brotli`를 하세요(zstd는 파이썬 3.14부터 기본). 웹소켓 대화와 캡처에 담긴 파일의 실제 종류, SHA-256도 보여 줍니다. 보고서에서 막는 규칙(방화벽, Suricata)과 연습 문제를 만들 수 있습니다. 캡처에 담긴 HTML 페이지를 모두 페이지 분석에 넘겨 볼 수도 있습니다.
- **의심스러운 메일 살펴보기(/tools/mail):** 메일 원본(`.eml`)에서 보낸 사람 속이기, SPF·DKIM·DMARC 실패, 보이는 주소와 다른 링크, 유명한 곳을 흉내 낸 주소, 위장한 첨부 파일을 찾습니다. 링크를 열거나 첨부 파일을 실행하지 않고, 넣은 메일은 저장하지 않습니다.
- **비밀번호와 해시 살펴보기(/tools/password):** 비밀번호에 흔한 낱말, 날짜, 자판 순서, 영문 자판으로 친 한글이 있는지 보고 버티는 시간을 어림합니다. 저장된 해시를 넣으면 종류와 설정이 안전한지 알려 줍니다. 넣은 값은 저장하지 않습니다.
- **요청 살펴보기(/tools/request):** HTTP 요청이나 curl 명령(개발자 도구의 Copy as cURL)을 붙여 넣으면 부분마다 뜻을 설명하고, 공격 흔적과 확인할 곳을 알려 줍니다. 같은 요청을 HTTP, curl, 파이썬으로 바꿔 보여 줍니다. 요청을 보내지 않고, 비밀 값은 가립니다.
- **정규식 살펴보기(/tools/regex):** 짧은 글로 서버를 멈추게 할 수 있는 정규식(ReDoS)을 실행하지 않고 찾아, 느려지게 하는 글과 고친 모양을 보여 줍니다. 서버 코드 검사(/code)도 파이썬 코드의 정규식을 같은 방법으로 봅니다.
- **파일 살펴보기(/tools/file):** 파일의 진짜 종류, 사진에 남은 위치 정보, PDF의 스크립트, 오피스·한글 문서의 매크로, 압축 안의 위험한 이름을 보여 줍니다. JPEG와 PNG는 정보를 지운 사본을 받을 수 있습니다. 파일을 저장하지 않습니다.
- **무엇이든 살펴보기(/tools/any):** 주소, 메일, 토큰, 요청, 해시, 인증서, 코드, 접속 기록, 캡처를 그대로 넣으면 종류를 알아보고 맞는 도구의 결과로 이어 줍니다.
- **도메인 설정 살펴보기(/tools/dns):** SPF, DKIM, DMARC, CAA, CNAME 레코드나 nslookup 결과를 붙여 넣으면, 남이 내 이름으로 메일을 보내거나 버려진 하위 도메인을 차지할 수 있는지와 고친 모양을 보여 줍니다. DNS를 조회하지 않습니다.
- **security.txt 만들기와 살펴보기(/tools/securitytxt):** 취약점을 알릴 곳을 적는 파일(RFC 9116)을 만들고, 이미 있는 파일에서 빠진 항목, 지난 날짜, 잘못된 줄을 찾습니다. 넣은 내용은 저장하지 않습니다.
- **응답 헤더 살펴보기(/tools/headers):** `curl -I`나 개발자 도구에서 복사한 응답 헤더를 붙여 넣으면 줄마다 뜻과 빠진 보안 설정, 고친 모양을 보여 줍니다. 접속하지 않습니다.
- **속임수 가려내기(/tools/quiz):** 주소, 파일, 쿠키, 명령, 클라우드 활동 기록 20개를 보고 위험한 것을 골라내는 퀴즈입니다. 답은 위 도구의 판정으로 설명합니다.
- **서버 로그인 기록(/logs/login):** 리눅스의 auth.log, secure, journalctl과 윈도우의 보안 이벤트(PowerShell로 뽑은 CSV)에서 비밀번호 대입, 맞히고 들어온 로그인, 그 뒤에 만든 계정과 실행한 위험한 명령을 찾습니다.
- **여러 기록 함께 보기(/logs/together):** 웹 접속 기록, 서버 로그인 기록, AWS 활동 기록, 패킷 캡처를 함께 올리면 같은 주소가 한 일을 시간표 하나로 합칩니다.
- **열린 포트 살펴보기(/tools/ports):** `ss`, `netstat`, `lsof`, `docker ps`, `nmap`의 결과를 붙여 넣으면 바깥에 열린 위험한 포트와 닫는 방법을 보여 줍니다. 직접 스캔하지 않습니다.
- **수상한 명령 살펴보기(/tools/command):** "이 명령을 붙여 넣으세요"라는 PowerShell이나 셸 명령을 실행하지 않고 읽습니다. 숨겨 적은 부분을 풀고, 받아서 바로 실행하기, 백신 끄기, 자동 실행 등록, 가짜 로봇 확인을 찾습니다.
- **저절로 실행되는 것 살펴보기(/tools/startup):** 윈도우의 자동 실행·예약 작업·서비스 목록이나 리눅스의 cron·systemd 설정을 붙여 넣으면 낯선 폴더, 닮은 이름, 숨은 명령을 찾습니다. 목록을 뽑는 명령은 화면에 있고, 사이트가 컴퓨터를 직접 읽지는 않습니다.
- **서버 권한 살펴보기(/tools/perm):** `ls -l`, SUID 목록, sudo 규칙, `/etc/passwd`, `id`의 결과를 붙여 넣으면 누구나 고치는 파일, 넓게 열린 열쇠, 낯선 SUID, 관리자와 같은 계정을 찾고 고치는 명령을 보여 줍니다.
- **달라진 것 살펴보기(/tools/changes):** 멀쩡할 때 뽑아 둔 목록과 지금 목록(열린 포트, 자동 실행, 권한과 계정, 파일 지문)을 비교해 새로 생긴 것, 바뀐 것, 사라진 것을 위험한 차례로 보여 줍니다.
- **사고 대응 순서(/tools/respond):** 무슨 일이 있었는지 고르면 지금 바로, 오늘 안에, 이번 주에 할 일을 차례로 보여 주고 맞는 도구와 신고처로 이어 줍니다. 표시한 것은 주소에만 담습니다.
- **취약점 점수 풀이(/tools/cvss):** CVSS 3.1 벡터를 붙여 넣으면 항목마다 뜻을 풀고 점수를 계산합니다. 직접 골라 매겨 볼 수도 있습니다.
- **내 사이트 점검표(/tools/checklist):** 사이트가 가진 기능을 고르면 확인할 것, 확인하는 방법, 관련 도구와 심화 편을 모아 줍니다. 표시한 것은 주소에만 담고 저장하지 않습니다.
- **사고 조사 연습(/tools/case):** 메일, 접속 기록, 코드, 응답 헤더를 단서로 가상의 쇼핑몰이 어떻게 뚫렸는지 9문제로 밝혀냅니다. 두 번째 사건(/tools/case/2)은 주문 번호 바꾸기와 토큰 위조입니다. 세 번째 사건(/tools/case/3)은 패킷 파일로 훔친 쿠키를 쫓습니다. 네 번째 사건(/tools/case/4)은 새어 나간 비밀번호로 서버에 들어온 사고입니다. 다섯 번째 사건(/tools/case/5)은 가짜 로봇 확인 화면에 속은 직원에게서 시작합니다. 여섯 번째 사건(/tools/case/6)은 청소가 덜 끝난 서버에서 남은 뒷문을 모두 찾습니다. 일곱 번째 사건(/tools/case/7)은 철자를 잘못 적은 라이브러리에서 시작합니다. 여덟 번째 사건(/tools/case/8)은 모두에게 열린 클라우드 저장소에서 시작합니다. 아홉 번째 사건(/tools/case/9)은 갑자기 늘어난 클라우드 요금의 까닭을 찾습니다. 열 번째 사건(/tools/case/10)은 어디에도 적어 두지 않은 데이터베이스 비밀번호가 새어 나간 길을 찾습니다. 열한 번째 사건(/tools/case/11)은 비밀번호도 2단계 인증도 뚫리지 않았는데 관리자 화면이 열린 까닭을 찾습니다. 열두 번째 사건(/tools/case/12)은 앱에서 로그인한 회원의 적립금이 사라진 까닭을 찾습니다. 열세 번째 사건(/tools/case/13)은 관리자만 보게 막아 둔 응모자 목록이 새어 나간 길을 찾습니다. 열네 번째 사건(/tools/case/14)은 만든 적 없는 버전의 라이브러리가 올라간 까닭을 찾습니다. 열다섯 번째 사건(/tools/case/15)은 로그인에 한 번도 실패하지 않고 직원의 비밀번호를 맞힌 까닭을 찾습니다. 열여섯 번째 사건(/tools/case/16)은 횟수 제한에 걸리지 않고 로그인 번호를 맞힌 방법을 찾습니다. 열일곱 번째 사건(/tools/case/17)은 회사가 보낸 진짜 메일을 눌렀는데 비밀번호를 빼앗긴 까닭을 찾습니다. 열여덟 번째 사건(/tools/case/18)은 한 번만 쓸 수 있는 쿠폰이 여러 번 쓰인 까닭을 찾습니다. 열아홉 번째 사건(/tools/case/19)은 진짜 주소를 눌렀을 뿐인데 주문 내역이 새어 나간 까닭을 찾습니다. 스무 번째 사건(/tools/case/20)은 내부 주소를 막아 둔 링크 미리 보기로 클라우드의 열쇠가 새어 나간 길을 찾습니다. 모두 맞히면 해결한 사건으로 기억합니다. 단서는 버튼 하나로 도구에서 열립니다.
- **주소 살펴보기(/tools/url):** 링크를 열지 않고 진짜로 가는 곳을 보여 줍니다. 닮은 글자, `@` 속임수, 다르게 적은 IP, 유명한 이름 흉내, 주소에 담긴 비밀 값을 찾습니다. 받은 문자를 통째로 붙여 넣어도 됩니다.
- **인증서 살펴보기(/tools/cert):** HTTPS 인증서의 기간, 쓸 수 있는 주소, 키의 세기, 중간 인증서의 순서를 쉬운 말로 보여 줍니다. 비밀 키가 함께 들어 있으면 알리고 짝이 맞는지 봅니다. 접속하거나 저장하지 않습니다.

연습용 캡처 파일은 [`tools/make_sample_capture.py`](tools/make_sample_capture.py)로 다시 만들 수 있습니다(자동 분석용 `sample-attack.pcap`은 [`tools/make_attack_capture.py`](tools/make_attack_capture.py), 실제 네트워크를 건드리지 않고 가짜 패킷을 조립). 두 스크립트는 `scapy`가 필요하며, [`requirements-dev.txt`](requirements-dev.txt)에 들어 있습니다.

페이지에 나오는 해설은 [`lab/lessons.py`](lab/lessons.py)에, 코드는 [`lab/app.py`](lab/app.py), [`lab/more_labs.py`](lab/more_labs.py), [`lab/scan_page.py`](lab/scan_page.py), [`lab/templates`](lab/templates)에 있습니다.

> 모든 계정, 주문, 비밀 파일은 연습용 가짜 값입니다.

## 테스트

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```
