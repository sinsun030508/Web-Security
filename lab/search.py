"""첫 화면의 검색: 실습 말고도 도구, 심화 편, 용어, 코드 문제, 사건을 제목과 설명으로 찾는다. 정답이나 힌트는 찾지 않는다."""

from flask import url_for

from lab import case_study, code_cards
from lab.deep import TOPICS
from lab.learn import GLOSSARY

# (이름, 화면의 이름표, 하는 일, 함께 찾을 말)
TOOLS = [
    ("취약점 점검", "scanner", "내 실습 사이트의 문제를 찾습니다.", "스캐너 scan 검사"),
    ("페이지 분석", "page_analyzer", "HTML의 폼, 스크립트, 헤더를 살펴봅니다.", "소스 csp page"),
    ("취약한 페이지와 안전한 페이지 비교", "page_compare", "두 페이지의 다른 점을 보여 줍니다.", "차이"),
    ("서버 코드 검사", "code_checker", "코드와 설정 파일에서 문제가 되는 줄을 찾습니다.",
     "파이썬 자바스크립트 php 자바 go c# 루비 러스트 c++ 코틀린 스위프트 docker 도커 nginx sshd_config php.ini redis postgresql pg_hba my.cnf mongodb 설정 graphql firebase sql code"),
    ("고치기 전과 뒤 견주기", "code_compare", "두 코드에서 없어진 문제와 새로 생긴 문제를 나눕니다.", "비교 diff"),
    ("취약한 줄 찾기", "code_quiz_list", "짧은 코드에서 문제가 되는 줄을 고릅니다.", "퀴즈 문제 코드"),
    ("직접 고쳐 보기", "code_practice_list", "취약한 코드를 고쳐서 채점받습니다.", "연습 코드"),
    ("내 코드의 주소 목록", "code_routes", "주소마다 로그인 확인이 보이는지 표로 정리합니다.", "라우트 권한 인가 접근 제어 관리자 route"),
    ("한 줄 정리", "code_cards", "문제마다 막는 법과 고친 코드를 찾아봅니다.", "언어 코드"),
    ("보안 설정 만들기", "harden", "쓰는 서버에 맞는 보안 설정을 만듭니다.", "nginx apache caddy flask django express 헤더 https hsts"),
    ("패킷 자동 분석", "packets_auto", "캡처 파일에서 공격과 새어 나간 값을 찾습니다.", "wireshark 와이어샤크 pcap har 캡처 http3 quic ipv6 ra dhcpv6 mitm6 llmnr nbns wpad 이름 속이기 ntlm 릴레이 0-RTT 재전송 replay"),
    ("필터 만들기", "packets_filters", "조건을 골라 Wireshark 필터를 만듭니다.", "와이어샤크 패킷"),
    ("패킷 분석 도전", "packets_challenge", "Wireshark로 직접 답을 찾습니다.", "와이어샤크 퀴즈 문제 캡처"),
    ("실습마다 오가는 패킷", "packets_labs", "실습의 공격이 패킷에서 어떻게 보이는지 봅니다.", "wireshark 와이어샤크 캡처"),
    ("Wireshark 튜토리얼", "wireshark", "화면 구성부터 공격 요청 찾기까지 따라 합니다.", "와이어샤크 패킷"),
    ("접속 기록 분석", "log_checker", "웹 서버의 접속 기록에서 공격을 찾습니다.", "로그 log access nginx apache iis"),
    ("메일 서버 기록", "mail_log", "빼앗긴 계정이 보낸 메일과 열린 서버를 찾습니다.", "로그 postfix dovecot 스팸 오픈 릴레이 maillog smtp"),
    ("GitHub와 쿠버네티스 감사 기록", "audit_log", "공개로 바뀐 저장소, 꺼진 보호 규칙, 읽힌 비밀, 파드 안에서 실행한 명령을 찾습니다.", "로그 깃허브 github audit 쿠버네티스 kubernetes k8s eks 배포 키"),
    ("명령 기록 살펴보기", "history_log", "bash, zsh, PowerShell의 명령 기록에서 침입한 사람이 한 일과 명령에 적어 남은 비밀번호를 찾습니다.", "bash_history zsh_history consolehost_history psreadline fish histfile 히스토리 셸 터미널 포렌식"),
    ("실행한 프로그램의 기록", "run_log", "웹 서버가 띄운 셸과 그 뒤에 실행한 명령을 찾습니다.", "로그 auditd execve 4688 4104 powershell sysmon 셸 명령"),
    ("내 앱의 기록", "app_log", "앱이 남긴 줄에서 비밀번호 대입, 번호를 올려 가며 본 정보, 가짜 줄을 찾습니다.", "로그 logging json 감사 로그인 내보내기"),
    ("기록 준비 안내", "log_ready", "사고가 나기 전에 켜 둘 기록과 설정, 보관 기간을 보여 줍니다.", "로그 보관 설정 logrotate auditd journald 접속기록 1년"),
    ("데이터베이스 기록", "db_log", "인젝션이 닿은 흔적과 통째로 읽거나 지운 표를 찾습니다.", "로그 postgresql mysql mariadb general log 랜섬"),
    ("CSP 위반 신고", "csp_log", "브라우저가 보낸 CSP 신고에서 잡음과 우리 것을 덜고 끼어든 스크립트를 찾습니다.", "csp report-uri report-to csp-violation 신고 콘텐츠 보안 정책 content security policy 스크립트 스키밍 magecart"),
    ("나가는 웹 기록", "proxy_log", "회사의 컴퓨터가 프록시를 거쳐 바깥으로 보낸 요청에서 수상한 것을 찾습니다.", "로그 squid 스퀴드 프록시 proxy connect 비컨 beacon c2 업로드 유출"),
    ("DNS 질의 기록", "dns_log", "이름에 실어 내보낸 자료와 무작위 이름을 찾습니다.", "로그 pihole 파이홀 dnsmasq bind unbound 터널링 dga route53"),
    ("웹 방화벽 기록", "waf_log", "적기만 한 공격, 막힌 뒤 지나간 요청, 멀쩡한 손님을 막은 규칙을 찾습니다.", "로그 waf modsecurity crs owasp 오탐 403 anomaly score 감사 기록"),
    ("방화벽 기록", "fire_log", "막히다가 통과한 접속과 수상하게 나간 접속을 찾습니다.", "로그 ufw iptables vpc flow logs 흐름 기록 pfirewall 포트 스캔"),
    ("서버 로그인 기록", "login_log", "비밀번호 대입과 들어온 뒤에 한 일을 찾습니다.", "로그 ssh auth.log 윈도우 이벤트 rdp"),
    ("클라우드 활동 기록", "cloud_log", "AWS 기록에서 훔친 열쇠와 새 관리자를 찾습니다.", "로그 cloudtrail iam s3"),
    ("여러 기록 함께 보기", "together", "여러 기록을 시간표 하나로 합칩니다.", "로그 타임라인"),
    ("공격 탐지 로그", "logs", "이 사이트에 들어온 공격 모양의 요청을 보여 줍니다.", "로그 waf ids"),
    ("무엇이든 살펴보기", "any_tool", "넣은 것의 종류를 알아보고 맞는 도구로 이어 줍니다.", "모름"),
    ("페이로드 도구", "tools", "글자를 URL, Base64, 해시로 바꿉니다.", "인코딩 디코딩 엔티티 16진수 변환"),
    ("주소 살펴보기", "url_tool", "링크를 열지 않고 진짜로 가는 곳을 보여 줍니다.", "url 링크 피싱 스미싱 문자"),
    ("의심스러운 메일 살펴보기", "mail_check", "보낸 사람 속이기와 가짜 링크를 찾습니다.", "이메일 피싱 eml spf"),
    ("토큰과 쿠키 살펴보기", "token_tool", "JWT와 로그인 쿠키의 내용과 설정을 봅니다.", "jwt 세션"),
    ("비밀번호와 해시 살펴보기", "password_tool", "얼마나 쉽게 맞힐 수 있는지 봅니다.", "bcrypt md5 암호"),
    ("요청 살펴보기", "request_tool", "HTTP 요청이나 curl 명령을 풀이합니다.", "http"),
    ("무작위 값 살펴보기", "random_tool", "세션 번호나 쿠폰 번호를 여러 개 넣어 다음 값을 짐작할 수 있는지 봅니다.", "난수 엔트로피 entropy uuid objectid ulid 예측 random 토큰 비트"),
    ("응답 헤더 살펴보기", "header_tool", "빠진 보안 헤더를 찾습니다.", "csp hsts http"),
    ("인증서 살펴보기", "cert_tool", "HTTPS 인증서를 쉬운 말로 풀이합니다.", "tls ssl pem"),
    ("정규식 살펴보기", "regex_tool", "서버를 멈추게 하는 정규식을 찾습니다.", "redos regex"),
    ("파일 살펴보기", "file_tool", "파일의 진짜 종류와 숨은 정보를 봅니다.", "사진 위치 gps pdf 매크로 압축 악성"),
    ("받은 저장소 살펴보기", "repo_tool", "남이 준 프로젝트를 열거나 설치하기만 해도 실행되는 것과 숨긴 코드를 찾습니다.", "면접 과제 코딩 테스트 github npm postinstall vscode tasks.json devcontainer git hook 공급망 악성코드"),
    ("VPN 설정 살펴보기", "vpn_tool", "WireGuard와 OpenVPN의 설정에서 겹치는 주소, 확인하지 않는 상대, 몰래 실행되는 명령을 찾습니다.", "vpn wireguard 와이어가드 openvpn 오픈vpn ovpn wg allowedips peer 재택근무"),
    ("데이터베이스 계정과 권한 살펴보기", "dbgrant_tool", "앱이 쓰는 계정이 너무 많은 것을 할 수 있는지, 모든 계정에 열린 표와 비밀번호 없는 계정이 있는지 찾습니다.", "database postgresql postgres mysql mariadb psql grant revoke public role superuser 데이터베이스 디비 권한 계정 역할 show grants mysql.user file"),
    ("GitHub 저장소 설정 살펴보기", "ghrepo_tool", "검토 없이 합쳐지는 가지, 쓰기 되는 자동 토큰과 배포 열쇠, 서명하지 않는 웹훅을 찾습니다.", "github gitlab 깃허브 저장소 repository branch protection ruleset 가지 보호 actions 권한 토큰 GITHUB_TOKEN deploy key 배포 열쇠 webhook 웹훅 collaborator 협력자 secret scanning gh api"),
    ("인증서 발급 기록 살펴보기", "ctlog_tool", "신청한 적 없는 인증서, 갱신이 멈춘 이름, 잊고 있던 시험용 서버를 찾습니다.", "certificate transparency ct log crt.sh crtsh 인증서 투명성 발급 기록 하위 도메인 subdomain 갱신 만료 let's encrypt certbot caa https"),
    ("패스키 살펴보기", "passkey_tool", "패스키의 등록과 로그인 때 오가는 값을 풀고, 서버가 확인할 것을 대신 확인합니다.", "passkey 패스키 webauthn fido2 fido 보안 키 yubikey challenge clientdatajson authenticatordata attestation rpid origin 지문 얼굴 생체 비밀번호 없는 로그인"),
    ("날짜를 다르게 읽는 언어들", "when_tool", "만료 시각 같은 값을 여섯 언어가 어느 순간으로 읽는지, 서버의 시간대와 초, 밀리초에 따라 어떻게 다른지 봅니다.", "날짜 시각 시간대 timezone utc kst 만료 exp expires 밀리초 milliseconds unix timestamp epoch date strtotime fromisoformat iso 8601 rfc 3339 윤초 NaN Invalid Date"),
    ("정규식 확인의 틈", "anchor_tool", "`^`와 `$`로 묶은 정규식을 줄바꿈이나 꼬리가 붙은 값이 지나가는지 여섯 언어로 봅니다.", "정규식 regex 앵커 anchor 줄바꿈 newline fullmatch match search find matches preg_match multiline 여러 줄 우회 유니코드 허용 목록 allowlist"),
    ("숫자를 다르게 읽는 언어들", "number_tool", "`1e9`, `0x10`, `5,000`, `NaN`을 Python, JavaScript, PHP, Go, SQLite가 어떤 수로 읽는지 나란히 보여 줍니다.", "숫자 parseInt Number NaN Infinity 1e9 지수 float int intval is_numeric isdigit atoi ParseFloat cast 한도 금액 음수 소수 전각"),
    ("값을 다르게 읽는 서버들", "param_tool", "같은 이름이 두 번 온 값, `a[b]`, JSON을 Flask, Express, PHP, Go가 저마다 무엇으로 읽는지 나란히 보여 줍니다.", "파라미터 중복 오염 hpp parameter pollution duplicate query string qs 배열 객체 json 대소문자 flask express php go request.values"),
    ("주소를 다르게 읽는 서버들", "route_tool", "앞의 서버에서 막은 경로가 대소문자, `//`, `%61` 같은 다른 모양으로 열리는지 따라가 봅니다.", "경로 우회 path bypass location proxy_pass nginx apache express flask go 정규화 대소문자 merge_slashes admin 관리자 403 404"),
    ("파일 이름 살펴보기", "filename_tool", "이중 확장자, 끝의 점, 글자를 뒤집는 문자가 든 이름을 서버와 브라우저가 어떻게 읽는지 봅니다.", "filename 이중 확장자 php.jpg U+202E RLO 업로드 AddHandler FilesMatch nginx htaccess web.config secure_filename scr 예약된 이름"),
    ("안에 품은 창의 권한", "frame_tool", "`iframe`의 sandbox와 allow, 양쪽의 헤더가 함께 무엇을 허락하는지 봅니다.", "iframe sandbox allow permissions-policy frame-ancestors frame-src x-frame-options srcdoc allow-same-origin allow-top-navigation 위젯 카메라 마이크 샌드박스"),
    ("주소가 새는 곳", "referrer_tool", "주소에 든 토큰과 개인정보가 그림, 스크립트, 링크를 따라 남의 사이트로 가는지 봅니다.", "referer referrer referrer-policy no-referrer unsafe-url noreferrer 주소 토큰 유출 재설정 링크 통계 스크립트 광고 픽셀 추적"),
    ("받은 파일을 여는 방법", "mime_tool", "올린 파일을 브라우저가 무엇으로 여는지, 스크립트가 도는지 봅니다.", "mime content-type nosniff x-content-type-options content-disposition attachment inline 업로드 올린 파일 svg html 스니핑 sniffing 내려받기"),
    ("HTTPS로 넘어가는 길", "https_tool", "http로 연 주소가 https에 닿을 때까지 어디가 평문인지, 다음에는 건너뛰는지 봅니다.", "https http hsts strict-transport-security includesubdomains preload 리다이렉트 이동 301 302 location 평문 sslstrip 가짜 와이파이 curl"),
    ("캐시 살펴보기", "cache_tool", "응답을 누가 저장하고 얼마나 다시 쓰는지, 다른 사람에게도 주는지 봅니다.", "캐시 cache cache-control no-store no-cache max-age s-maxage private public vary age x-cache hit cdn 프록시 proxy_cache"),
    ("CORS 살펴보기", "cors_tool", "다른 사이트의 스크립트가 우리 API의 답을 읽는지 따라가 봅니다.", "cors 출처 origin preflight options 미리 묻는 요청 access-control-allow-origin 동일 출처 정책 sop vary 교차 출처"),
    ("쿠키 살펴보기", "cookie_tool", "쿠키가 어떤 요청에 실리는지 보고, 브라우저가 버리는 쿠키와 고칠 수 있는 값을 찾습니다.", "cookie 쿠키 set-cookie samesite httponly secure domain path __host- 세션 csrf 하위 도메인"),
    ("부품 목록(SBOM) 살펴보기", "sbom_tool", "프로그램에 든 라이브러리의 목록에서 악성 버전과 빈칸, 달라진 부품을 찾습니다.", "sbom 에스봄 cyclonedx spdx vex purl 부품 자재 명세서 bom 공급망 라이브러리 목록 supply chain"),
    ("탐지 규칙 살펴보기", "sigma_tool", "Sigma 규칙이 무엇을 찾는지 풀고, 한 번도 맞지 않을 조건을 짚고, 기록에 맞춰 봅니다.", "sigma 시그마 탐지 규칙 룰 detection rule yaml siem 알림 alert 오탐 edr 관제 sysmon elastic splunk"),
    ("실행 중인 프로그램 살펴보기", "process_tool", "지워진 파일로 도는 것, 웹 서버가 띄운 셸, 이름을 속인 것, 명령줄에 드러난 비밀 값을 찾습니다.", "process ps aux top 프로세스 프로그램 목록 실행 중 채굴기 miner xmrig 웹셸 셸 reverse shell memfd deleted kworker hidepid 리눅스 서버"),
    ("공유기와 와이파이 설정 살펴보기", "router_tool", "약한 와이파이 암호, 바깥에 열린 문, 안쪽에 닿는 손님용 와이파이를 찾습니다.", "router wifi 와이파이 무선 공유기 openwrt uci hostapd wpa wpa2 wpa3 wep tkip wps upnp 포트 포워딩 dmz guest 손님 iptime netsh wlan"),
    ("윈도우 보안 설정 살펴보기", "windows_tool", "PowerShell에서 받은 결과로 꺼진 보호, 백신의 넓은 예외, 옛 공유 방식을 찾습니다.", "windows defender 디펜더 백신 예외 smbv1 uac bitlocker 비트로커 방화벽 wdigest rdp 원격 데스크톱 net accounts get-mppreference"),
    ("DNS 서버 설정 살펴보기", "nameserver_tool", "BIND와 unbound의 설정, 존 파일에서 아무나 쓰는 서버와 아무나 고치는 도메인을 찾습니다.", "bind named.conf unbound zone 존 파일 오픈 리졸버 open resolver axfr allow-transfer allow-update dnssec 네임서버"),
    ("메일 서버 설정 살펴보기", "mailserver_tool", "Postfix와 Dovecot의 설정에서 남의 메일을 대신 보내 주는 곳을 찾습니다.", "postfix main.cf master.cf postconf dovecot doveconf open relay 오픈 릴레이 스팸 mynetworks smtp imap"),
    ("공유 폴더 설정 살펴보기", "share_tool", "Samba와 NFS의 설정에서 아무나 읽거나 고칠 수 있는 폴더를 찾습니다.", "samba smb.conf nfs exports 공유 폴더 파일 서버 SMB1 guest no_root_squash NAS 랜섬웨어"),
    ("sudo 설정 살펴보기", "sudo_tool", "sudoers 파일과 sudo -l의 결과에서 관리자를 통째로 준 줄을 찾습니다.", "sudo sudoers visudo NOPASSWD NOEXEC env_keep 권한 상승 관리자 root"),
    ("서비스 권한 살펴보기", "unit_tool", "systemd 서비스 파일에서 뚫렸을 때 피해가 커지는 설정을 찾습니다.", "systemd service 유닛 unit systemctl hardening 샌드박스 nonewprivileges protectsystem dynamicuser"),
    ("SSH 열쇠 살펴보기", "ssh_tool", "서버에 등록된 열쇠, 접속 설정, 아는 서버 목록에서 위험한 것을 찾고 지문을 로그인 기록과 맞춥니다.", "authorized_keys known_hosts ssh_config 지문 fingerprint sha256 ed25519 rsa 공개키 stricthostkeychecking agent forwarding"),
    ("웹 서버 폴더 살펴보기", "webroot_tool", "웹 폴더의 파일 목록에서 올려진 실행 파일(웹셸), 시각을 꾸민 코드, 누구나 받아 갈 수 있는 백업과 .git을 찾습니다.", "webshell 웹쉘 뒷문 backdoor uploads php aspx jsp .env .git find mtime ctime 변조"),
    ("백업과 복구 살펴보기", "backup_tool", "백업 스크립트, 크론 표, 백업 목록에서 비었거나 빠졌거나 서버와 함께 잠길 백업을 찾습니다.", "backup restore mysqldump pg_dump restic borg rsync s3 cron 덤프 되돌리기 랜섬웨어 3-2-1"),
    ("AI 도구 연결 살펴보기", "mcp_tool", "AI 비서에 붙이는 도구 서버(MCP)의 설정과 도구 설명에서 숨은 지시와 넓은 권한을 찾습니다.", "mcp model context protocol mcp.json claude cursor 에이전트 agent 도구 오염 tool poisoning npx uvx 프롬프트 인젝션"),
    ("새어 나간 열쇠 알아보기", "key_tool", "API 열쇠와 토큰이 어느 서비스의 것인지, 무엇을 할 수 있는지, 끊는 순서와 볼 기록을 알려 줍니다.", "api key 키 토큰 유출 폐기 취소 aws github stripe slack openai env akia ghp revoke rotate"),
    ("로그인 연동 살펴보기", "sso_tool", "소셜 로그인과 회사 로그인의 주소, 설정, 증명에서 빠진 확인을 찾습니다.", "oauth oidc openid saml sso state pkce nonce redirect_uri 소셜 로그인 구글 카카오 네이버 xsw"),
    ("설치된 라이브러리 살펴보기", "libs_tool", "잠금 파일의 낯선 주소, 악성 코드가 들어 있던 버전, 설치한 뒤에 바뀐 파일을 찾습니다.", "npm pip node_modules site-packages package-lock yarn pnpm lock 공급망 supply chain postinstall tgz whl"),
    ("브라우저 확장 프로그램 살펴보기", "extension_tool", "권한을 풀이하고 쿠키를 내보내는 코드를 찾습니다.", "크롬 엣지 익스텐션 extension manifest crx 부가 기능"),
    ("도메인 설정 살펴보기", "dns_tool", "메일 사칭과 버려진 하위 도메인을 막습니다.", "dns spf dkim dmarc cname"),
    ("계정 목록 살펴보기", "account_tool", "오래 쓰지 않은 관리자와 2단계 인증이 꺼진 계정을 찾습니다.", "퇴사자 휴면 mfa 2fa csv iam 사용자 google workspace aws"),
    ("스크립트 지문 만들기", "integrity_tool", "integrity 값을 만들고 확인합니다.", "sri 해시 cdn 외부 스크립트 공급망"),
    ("security.txt 만들기", "securitytxt_tool", "취약점을 알릴 곳을 적는 파일을 만듭니다.", "신고"),
    ("열린 포트 살펴보기", "port_tool", "바깥에 열린 위험한 포트를 찾습니다.", "nmap netstat ss 방화벽"),
    ("수상한 명령 살펴보기", "command_tool", "붙여 넣으라는 명령이 하는 일을 읽습니다.", "powershell 파워셸 셸 악성"),
    ("저절로 실행되는 것 살펴보기", "startup_tool", "자동 실행과 예약 작업에서 낯선 것을 찾습니다.", "시작 프로그램 cron 서비스 악성 뒷문"),
    ("방화벽 규칙 살펴보기", "firewall_tool", "인터넷에서 닿는 포트와 쓰이지 않는 규칙을 찾습니다.", "iptables ufw nftables nft 보안 그룹 security group aws 윈도우 방화벽 netsh"),
    ("도커 살펴보기", "container_tool", "컨테이너의 너무 넓은 권한과 이미지에 남은 비밀 값을 찾습니다.", "docker 도커 컨테이너 이미지 inspect history privileged podman compose"),
    ("서버 권한 살펴보기", "perm_tool", "누구나 고치는 파일과 넓은 권한을 찾습니다.", "리눅스 suid sudo chmod"),
    ("달라진 것 살펴보기", "changes_tool", "멀쩡할 때와 지금을 견줍니다.", "비교 변경"),
    ("취약점 보고서 쓰기", "report_tool", "찾은 문제를 신고할 글로 정리합니다.", "신고 버그바운티 제보 마크다운"),
    ("취약점 점수 풀이", "cvss_tool", "CVSS 점수를 풀이하고 계산합니다.", "cve"),
    ("내 사이트 점검표", "site_checklist", "사이트의 기능마다 확인할 것을 모아 줍니다.", "체크리스트"),
    ("사고 대응 순서", "respond", "당했을 때 할 일을 차례로 보여 줍니다.", "해킹 신고 랜섬웨어 유출"),
    ("속임수 가려내기", "trick_quiz", "위험한 주소와 파일을 골라내는 퀴즈입니다.", "문제 피싱"),
    ("종합 모의 시험", "exam_start", "여러 문제집에서 섞어 내고 약한 주제를 알려 줍니다.", "문제 퀴즈 점수"),
    ("자가 점검 퀴즈", "quiz", "배운 것을 확인하는 객관식 문제입니다.", "문제"),
    ("학습 순서", "learn_path", "주제별로 무엇부터 할지 알려 줍니다.", "처음 시작"),
    ("오늘의 연습", "today", "날마다 짧은 연습을 골라 줍니다.", "처음 시작"),
    ("HTTP 기초", "http_basics", "요청과 응답, 상태 코드, 헤더를 배웁니다.", "쿠키 get post"),
]


def find(word: str) -> list[tuple[str, list[tuple[str, str, str]]]]:
    """[(종류, [(제목, 설명, 주소)])]. 낱말이 여럿이면 모두 들어 있는 것만 찾는다."""
    words = word.lower().split()
    if not words:
        return []

    def hit(*texts):
        whole = " ".join(texts).lower()
        return all(w in whole for w in words)

    groups = [
        ("도구와 화면", [(name, what, url_for(end)) for name, end, what, more in TOOLS if hit(name, what, more)]),
        ("공격 심화", [(t[0], t[1], url_for("deep_topic", key=key)) for key, t in TOPICS.items() if hit(key, *t[:2], t[3])]),
        ("코드 한 줄 정리", [(card[1], card[2], url_for("code_cards", q=card[1])) for _title, cards in code_cards.find() for card in cards if hit(card[0], card[1], card[2])]),
        ("사고 조사 연습", [(f"{n}. {c.title}", c.lead, url_for("case_study", number=n)) for n, c in enumerate(case_study.CASES, 1) if hit(c.title, c.lead)]),
        ("용어 사전", [(name, what, url_for("glossary")) for name, what in GLOSSARY if hit(name, what)]),
    ]
    return [(title, rows) for title, rows in groups if rows]
