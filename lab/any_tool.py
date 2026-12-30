"""무엇이든 살펴보기: 붙여 넣은 글이나 파일의 종류를 알아보고 맞는 도구로 넘긴다.

분석은 하지 않는다. 브라우저가 같은 내용을 그 도구에 다시 보내게 해서(307), 내용이 주소나 서버에 남지 않는다.
"""

import io
import re
import zipfile

from flask import redirect, render_template, request, url_for

from lab.access_log import is_row
from lab.account_tool import is_account_list
from lab.cert_tool import BLOCK
from lab.app_log import is_app_log
from lab.audit_log import is_audit_log
from lab.cloud_log import is_cloud_log
from lab.run_log import is_run_log
from lab.history_log import HISTORY_NAME, is_history
from lab.code_app import looks_like_app
from lab.code_check import SUFFIXES, guess_lang, is_code, suffix
from lab.code_server import kind_of
from lab.code_policy import is_policy
from lab.command_tool import is_command
from lab.container_tool import is_container
from lab.db_log import is_db_log
from lab.dns_log import is_dns_log
from lab.csp_log import is_csp_log
from lab.proxy_log import is_proxy_log
from lab.docker_log import boxes, log_rows
from lab.extension_tool import is_manifest
from lab.fire_log import is_fire_log
from lab.firewall_tool import is_firewall
from lab.login_log import is_login_log
from lab.mail_log import is_mail_log
from lab.password_tool import check_hash
from lab.image_file import is_image
from lab.pcap_files import sniff
from lab.perm_tool import is_perm_list
from lab.port_tool import is_port_list
from lab.random_tool import is_values
from lab.libs_tool import lock_kind
from lab.repo_tool import is_repo
from lab.key_tool import has_keys, is_key
from lab.mcp_tool import is_mcp
from lab.backup_tool import is_backup
from lab.webroot_tool import is_webroot
from lab.ssh_tool import is_ssh
from lab.unit_tool import is_unit
from lab.sudo_tool import is_sudo
from lab.share_tool import is_share
from lab.mailserver_tool import is_mailserver
from lab.nameserver_tool import is_nameserver
from lab.dbgrant_tool import is_dbgrant
from lab.ghrepo_tool import is_ghrepo
from lab.ctlog_tool import is_ctlog
from lab.passkey_tool import is_passkey
from lab.process_tool import is_process
from lab.cookie_tool import is_cookies
from lab.cache_tool import is_cache
from lab.cors_tool import is_cors
from lab.https_tool import is_https
from lab.mime_tool import is_mime
from lab.referrer_tool import is_referrer
from lab.filename_tool import is_names
from lab.route_tool import is_route
from lab.param_tool import is_params
from lab.number_tool import is_number
from lab.anchor_tool import is_anchor
from lab.when_tool import is_when
from lab.same_tool import is_same
from lab.join_tool import is_join
from lab.yaml_tool import is_yaml
from lab.json_tool import is_json
from lab.csv_tool import is_csv
from lab.address_tool import is_addresses
from lab.zip_tool import is_zip_text, splits
from lab.length_tool import is_lengths
from lab.framing_tool import is_framing
from lab.hashes_tool import is_hashes
from lab.cookieread_tool import is_cookieread
from lab.html_tool import is_piece
from lab.frame_tool import is_frame
from lab.sbom_tool import is_sbom
from lab.signin_log import is_signin_log
from lab.sigma_tool import is_sigma
from lab.router_tool import is_router
from lab.windows_tool import is_windows
from lab.vpn_tool import is_vpn
from lab.hwp_tool import is_paper, is_paper_text
from lab.apk_tool import is_apk, is_apk_text
from lab.profile_tool import is_profile, is_profile_text
from lab.har_tool import is_har
from lab.note_tool import is_note, is_note_file
from lab.scope_tool import is_scope
from lab.browser_tool import is_browser
from lab.firefox_tool import is_firefox
from lab.gitset_tool import is_gitset
from lab.hosts_tool import FILE_NAME as HOSTS_NAME, is_hosts
from lab.remote_tool import is_remote
from lab.setfile_tool import is_setfile
from lab.applink_tool import is_applink
from lab.tfstate_tool import is_tfstate
from lab.task_tool import is_tasks
from lab.code_swcache import is_worker
from lab.metrics_tool import is_metrics
from lab.sourcemap_tool import is_sourcemap
from lab.sent import decoded
from lab.phone_tool import is_phone
from lab.wallet_tool import is_wallet
from lab.signed_tool import is_signed
from lab.sms_tool import is_marked, is_sms
from lab.source_read import is_sources
from lab.vault_read import is_1pux, is_vault
from lab.ics_tool import is_ics
from lab.left_tool import is_office, is_office_text
from lab.pdf_tool import is_pdf_text
from lab.lnk_tool import is_shortcut_text
from lab.macro_tool import has_macro, starts_itself
from lab.qr_tool import is_qr_text
from lab.release_tool import is_release
from lab.git_log import is_git_log
from lab.env_tool import is_env
from lab.ignore_tool import is_ignore
from lab.reply_tool import is_reply
from lab.sealed_tool import is_sealed
from lab.mailrules_tool import is_mailrules
from lab.sso_tool import is_sso
from lab.securitytxt_tool import is_security_txt
from lab.startup_tool import is_startup_list
from lab.tools import transform
from lab.waf_log import is_waf_log
from lab.xml_entity import has_entities
from lab.url_tool import find_addresses

# (화면 이름, 제목, 설명)
TOOLS = [
    ("url_tool", "주소", "링크를 열지 않고 진짜로 가는 곳을 봅니다. 받은 문자를 통째로 넣어도 됩니다."),
    ("mail_check", "의심스러운 메일", "보낸 사람을 속였는지, 링크와 첨부 파일이 위험한지 봅니다."),
    ("dns_tool", "도메인 설정", "남이 내 이름으로 메일을 보내거나 버려진 하위 도메인을 차지할 수 있는지 DNS 레코드로 봅니다."),
    ("command_tool", "수상한 명령", "붙여 넣으라는 PowerShell이나 셸 명령을 실행하지 않고 풀어서 무엇을 하는지 봅니다."),
    ("startup_tool", "저절로 실행되는 것", "자동 실행, 예약 작업, 서비스, cron의 목록에서 악성코드가 숨은 자리를 찾습니다."),
    ("file_tool", "파일", "진짜 종류, 사진에 남은 위치 정보, 숨은 스크립트를 찾습니다."),
    ("mailrules_tool", "메일 규칙", "Gmail의 필터, Exchange의 규칙과 전달 설정, Sieve에서 메일을 몰래 바깥으로 보내거나 숨기는 것을 찾습니다."),
    ("sealed_tool", "암호문 살펴보기", "내 앱이 저장한 암호문을 나란히 놓고, 되풀이되는 조각과 다시 쓴 논스를 찾습니다."),
    ("reply_tool", "API 응답 살펴보기", "API가 돌려준 JSON에서 나가지 말아야 할 칸과 오류의 속사정을 찾고, 두 계정이 받은 응답을 견줍니다."),
    ("ignore_tool", "제외 목록 살펴보기", "git, 도커, npm이 제외 목록을 읽는 대로 셈해 비밀 파일이 어디로 나가는지 봅니다."),
    ("env_tool", ".env 살펴보기", "같은 .env를 docker, Node, 파이썬, bash가 읽는 대로 셈해 비밀번호가 잘리거나 비는 줄을 찾습니다."),
    ("git_log", "git 커밋 기록", "커밋 기록과 git fetch의 결과에서 남의 이름을 쓴 커밋, 옮겨진 태그, 조용히 바뀐 자동 실행 파일을 찾습니다."),
    ("release_tool", "라이브러리가 나온 기록", "npm과 PyPI의 발행 기록에서 갑자기 바뀐 올린 사람, 새로 생긴 설치 스크립트, 사라진 출처 증명을 찾습니다."),
    ("qr_tool", "QR 코드", "QR 그림에 담긴 글을 풀어, 찍으면 어디로 가고 무엇을 허락하게 되는지 보여 줍니다."),
    ("macro_tool", "문서 속 매크로", "문서를 열지 않고 매크로의 글을 꺼내, 저절로 시작하는 것과 숨긴 글을 보여 줍니다."),
    ("lnk_tool", "바로가기", "바로가기(.lnk, .url)를 열면 실제로 무엇이 실행되는지, 문서인 척하는지 보여 줍니다."),
    ("pdf_tool", "PDF", "PDF가 열릴 때 저절로 하는 일, 링크의 진짜 주소, 붙인 파일, 검게 가렸지만 남은 글, 지웠지만 옛 판에 남은 글을 찾습니다."),
    ("left_tool", "보낼 문서에 남은 것", "워드, 엑셀, 파워포인트에서 지운 글의 기록, 메모, 숨긴 시트와 줄, 잘라 낸 그림의 나머지, 표 뒤에 붙은 원본처럼 화면에 안 보이는데 함께 나가는 것을 찾습니다."),
    ("source_tool", "설치 저장소 설정", "리눅스 서버가 프로그램을 받아 오는 곳(apt, dnf, pacman, 알파인)의 설정에서 서명을 확인하지 않는 저장소와 열쇠를 아무 데나 믿는 저장소를 찾습니다."),
    ("metrics_tool", "서버 상태 숫자", "서버 상태 숫자 화면(/metrics)에 새어 나가는 토큰과 재설정 링크, 손님의 메일 주소, 바깥에 보이는 사업의 숫자와 안쪽 이름을 찾습니다."),
    ("worker_tool", "서비스 워커", "사이트가 브라우저에 심어 두는 서비스 워커(sw.js)가 무엇을 저장하고, 보내는 값을 가로채 어디로 보내는지 찾고, 이미 심어진 것을 거두어들이는 스크립트를 보여 줍니다."),
    ("task_tool", "윈도우 예약 작업", "내보낸 예약 작업(XML)에서 숨긴 작업, 관리자 권한으로 아무나 고칠 수 있는 자리의 프로그램, 숨긴 명령을 찾습니다."),
    ("tfstate_tool", "테라폼 상태 파일", "terraform.tfstate에 글자 그대로 남은 비밀번호와 열쇠, 인터넷에 열린 포트와 데이터베이스를 찾고, 새어 나갔다면 무엇부터 바꿀지 알려 줍니다."),
    ("applink_tool", "앱 연결 파일", "웹 주소를 앱으로 여는 파일(assetlinks.json, apple-app-site-association)에서 어느 앱에 링크와 비밀번호를 맡겼는지, 누구나 서명할 수 있는 열쇠를 믿고 있지 않은지 봅니다."),
    ("sourcemap_tool", "소스맵", "줄인 스크립트의 소스맵(.map)에서 되살아나는 원래 소스와, 그 안에 남은 비밀 값, 시험 서버의 주소, 빈틈을 알려 주는 주석을 찾아 줍니다."),
    ("setfile_tool", "받은 설정 파일(.rdp, .reg)", "메일로 받은 원격 접속 파일(.rdp)과 레지스트리 파일(.reg)을 열면 무엇이 넘어가고 바뀌는지, 디스크를 넘기는 줄과 백신을 끄는 줄을 찾아 줍니다."),
    ("remote_tool", "원격으로 들어온 흔적", "애니데스크, 팀뷰어, 윈도우 원격 데스크톱의 기록에서 누가 언제 어떻게 들어왔는지, 밤에 비밀번호만으로 들어온 사람과 가져간 파일을 찾아 줍니다."),
    ("browser_tool", "내 브라우저의 허락", "크롬과 엣지의 설정 파일에서, 가짜 바이러스 경고를 보내는 알림과 바뀐 첫 화면, 스토어 밖에서 들어온 확장 프로그램을 찾아 줍니다."),
    ("hosts_tool", "hosts 파일", "사이트 이름을 엉뚱한 서버로 보내는 줄, 백신과 업데이트를 막은 줄, 빈 줄로 밀어 숨긴 줄을 찾아 줍니다."),
    ("gitset_tool", "내 git 설정", "인증서 확인을 끈 줄, 글자 그대로 저장되는 토큰, 저장소마다 저절로 실행되는 명령을 찾아 줍니다."),
    ("firefox_tool", "파이어폭스 설정", "파이어폭스의 prefs.js와 user.js에서 끈 보호 기능, 바뀐 프록시와 DNS, 믿는 인증서 설정을 찾아 줍니다."),
    ("phone_tool", "내 휴대전화의 앱", "안드로이드 휴대전화에 깔린 앱의 목록에서, 스토어 밖에서 왔거나 화면과 문자를 읽을 수 있게 켜진 앱을 찾아 줍니다."),
    ("wallet_tool", "지갑 서명 요청", "가상자산 지갑이 서명하겠냐고 물을 때, 서명하면 무엇이 누구에게 얼마나 넘어가는지와 되돌리는 법을 알려 줍니다."),
    ("scope_tool", "연결된 앱의 권한", "'구글로 로그인'이나 앱 연결 화면에서 허락하면 그 앱이 내 메일과 파일로 무엇을 할 수 있는지, 허락을 어떻게 거두는지 알려 줍니다."),
    ("note_tool", "보낼 노트북과 Postman 모음", "주피터 노트북과 Postman 파일을 나누기 전에 봅니다. 저장된 출력, 오류 메시지, 예제 응답에 남은 비밀 값을 찾아 가립니다."),
    ("sms_tool", "수상한 문자", "받은 문자가 어떤 속임수의 말투인지, 누르면 무엇을 노리는지, 이미 눌렀다면 무엇을 할지 알려 줍니다."),
    ("signed_tool", "서명한 주소", "클라우드 저장소의 파일을 잠깐 열어 주는 긴 링크가 무엇을, 누구에게, 언제까지 여는지와 끊는 법을 알려 줍니다."),
    ("har_tool", "보낼 HAR 파일", "고객센터에 보낼 브라우저 기록(HAR)에서 로그인 쿠키, 토큰, 비밀번호를 찾고 가린 파일로 바꿔 줍니다."),
    ("vault_tool", "내보낸 비밀번호 목록", "크롬이나 비밀번호 관리 앱에서 내보낸 목록에서 돌려 쓴 비밀번호, 약한 비밀번호, 함께 든 2단계 인증의 열쇠를 찾고 바꿀 차례를 알려 줍니다."),
    ("profile_tool", "아이폰 설정 파일", "웹이나 문자로 받은 아이폰 설정 파일(.mobileconfig)이 원격 관리, VPN, 프록시, 남의 루트 인증서를 넣는지 설치하기 전에 봅니다."),
    ("apk_tool", "받은 앱", "문자나 메신저로 받은 안드로이드 앱(.apk)이 문자를 읽는지, 전화를 가로채는지, 안에 다른 앱을 숨겼는지, 누가 서명했는지 설치하기 전에 봅니다."),
    ("hwp_tool", "한글 문서", "한글 문서(.hwpx, .hwp)에 스크립트나 위험한 링크, 숨은 파일이 있는지와 메모, 지운 글, 앞사람의 미리 보기가 남았는지 열기 전에 봅니다."),
    ("ics_tool", "달력 초대", "회의 초대(.ics)를 부른 사람이 진짜인지, 회의 링크가 어디로 가는지, 결제 안내인 척하는 일정인지, 우리 시각으로 언제인지 등록하기 전에 봅니다."),
    ("vpn_tool", "VPN 설정", "WireGuard와 OpenVPN의 설정에서 겹치는 주소, 확인하지 않는 상대, 몰래 실행되는 명령을 찾습니다."),
    ("dbgrant_tool", "데이터베이스 계정과 권한", "앱이 쓰는 계정이 너무 많은 것을 할 수 있는지, 모든 계정에 열린 표와 비밀번호 없는 계정이 있는지 찾습니다."),
    ("ghrepo_tool", "GitHub 저장소 설정", "검토 없이 합쳐지는 가지, 쓰기 되는 자동 토큰과 배포 열쇠, 서명하지 않는 웹훅을 찾습니다."),
    ("ctlog_tool", "인증서 발급 기록", "신청한 적 없는 인증서, 갱신이 멈춘 이름, 잊고 있던 시험용 서버를 찾습니다."),
    ("cookieread_tool", "같은 쿠키를 다르게 읽는 서버들", "Cookie 머리글 한 줄을 서버마다 무엇으로 읽는지 보여 줍니다."),
    ("html_tool", "같은 HTML을 다르게 읽는 거르개와 브라우저", "태그를 지운 뒤에 브라우저가 실행할 것이 남는지 보여 줍니다."),
    ("framing_tool", "같은 요청을 다르게 읽는 서버들", "요청 글을 서버마다 어디서 끊어 몇 개로 읽는지 보여 줍니다."),
    ("length_tool", "길이를 다르게 세는 언어들", "글의 길이를 단위마다 세고, 자르면 어떻게 되는지 보여 줍니다."),
    ("zip_tool", "같은 ZIP을 다르게 읽는 프로그램들", "ZIP을 프로그램마다 어떤 파일들로 읽는지 보여 줍니다."),
    ("address_tool", "같은 메일 주소를 다르게 읽는 프로그램들", "메일 주소를 프로그램마다 누구에게 보낼 주소로 읽는지 보여 줍니다."),
    ("csv_tool", "같은 CSV를 다르게 읽는 프로그램들", "CSV의 줄과 칸을 라이브러리마다 어떻게 나누는지 보여 줍니다."),
    ("json_tool", "같은 JSON을 다르게 읽는 프로그램들", "JSON을 라이브러리마다 받는지, 어떤 값으로 읽는지 보여 줍니다."),
    ("yaml_tool", "같은 YAML을 다르게 읽는 프로그램들", "YAML 설정의 값을 라이브러리마다 어떻게 읽는지 보여 줍니다."),
    ("join_tool", "경로를 합치는 법이 다른 언어들", "폴더와 이름을 합치면 언어마다 어느 파일을 가리키는지 보여 줍니다. 첫 줄에 바탕 폴더, 둘째 줄에 이름을 적습니다."),
    ("same_tool", "같은지 비교하는 법이 다른 언어들", "두 글을 언어와 DB마다 같다고 보는지 보여 줍니다. 한 줄에 하나씩, 두 줄로 적습니다."),
    ("when_tool", "날짜를 다르게 읽는 언어들", "날짜나 시각을 언어마다 어느 순간으로 읽는지 보여 줍니다. 한 줄에 하나씩 적습니다."),
    ("anchor_tool", "정규식 확인의 틈", "확인에 쓰는 정규식을 언어마다 어떤 값이 지나가는지 보여 줍니다. 첫 줄에 정규식, 다음 줄에 통과해야 할 값을 적습니다."),
    ("number_tool", "숫자를 다르게 읽는 언어들", "`1e9`나 `NaN` 같은 값을 언어마다 어떤 수로 읽는지, 한도 확인을 지나가는지 보여 줍니다."),
    ("param_tool", "값을 다르게 읽는 서버들", "같은 이름이 두 번 온 값이나 JSON을 Flask, Express, PHP, Go가 저마다 무엇으로 읽는지 나란히 보여 줍니다."),
    ("hashes_tool", "저장된 비밀번호 한꺼번에 보기", "회원 표나 계정 파일에서 비밀번호를 저장한 방식과 세기를 셉니다."),
    ("pair_tool", "앞뒤 서버 짝 맞추기", "앞과 뒤의 프로그램을 고르면 같은 글을 다르게 읽는 예를 모아 보여 줍니다."),
    ("route_tool", "주소를 다르게 읽는 서버들", "nginx나 Apache에서 막은 경로를 다르게 적으면 뒤의 프로그램이 여는지 따라가 봅니다."),
    ("filename_tool", "파일 이름 살펴보기", "올린 파일의 이름을 웹 서버, 윈도우, 브라우저가 저마다 어떻게 읽는지 나란히 보여 줍니다."),
    ("frame_tool", "안에 품은 창의 권한", "`iframe`으로 품은 창이 뜨는지, 바깥 화면과 카메라에 손이 닿는지를 창마다 보여 줍니다."),
    ("referrer_tool", "주소가 새는 곳", "주소에 든 비밀 값이 요청마다 `Referer`에 실려 남의 사이트로 가는지 보여 줍니다."),
    ("mime_tool", "받은 파일을 여는 방법", "올린 파일 같은 응답을 브라우저가 무엇으로 여는지, 스크립트가 도는지 보여 줍니다."),
    ("https_tool", "HTTPS로 넘어가는 길", "http로 연 주소가 https에 닿을 때까지 평문 구간과 HSTS가 듣는 이름을 보여 줍니다."),
    ("cache_tool", "캐시", "응답을 브라우저와 중간 캐시가 저장하는지, 얼마나 다시 쓰고 누구에게 주는지 보여 줍니다."),
    ("cors_tool", "CORS", "다른 사이트의 스크립트가 보낸 요청이 서버에 닿는지, 답을 읽는지 한 단계씩 보여 줍니다."),
    ("cookie_tool", "쿠키", "받은 쿠키가 어떤 요청에 실리는지 표로 보여 주고, 브라우저가 버리는 것과 고칠 수 있는 값을 찾습니다."),
    ("sbom_tool", "부품 목록(SBOM)", "CycloneDX와 SPDX 목록에서 악성 버전, 빠진 버전과 지문, 지난번과 달라진 부품을 찾습니다."),
    ("passkey_tool", "패스키", "등록과 로그인 때 오가는 값을 풀고, 출처, challenge, 본인 확인, 서명을 대신 확인합니다."),
    ("sigma_tool", "탐지 규칙", "Sigma 규칙이 무엇을 찾는지 풀고, 한 번도 맞지 않을 조건을 짚고, 기록에 맞춰 봅니다."),
    ("process_tool", "실행 중인 프로그램", "지워진 파일로 도는 것, 웹 서버가 띄운 셸, 이름을 속인 것, 명령줄에 드러난 비밀 값을 찾습니다."),
    ("router_tool", "공유기와 와이파이 설정", "약한 와이파이 암호, 바깥에 열린 문, 안쪽에 닿는 손님용 와이파이를 찾습니다."),
    ("windows_tool", "윈도우 보안 설정", "PowerShell에서 받은 결과로 꺼진 보호, 백신의 넓은 예외, 옛 공유 방식을 찾습니다."),
    ("nameserver_tool", "DNS 서버 설정", "BIND, unbound, dnsmasq의 설정과 존 파일에서 아무나 쓰는 서버와 아무나 고치는 도메인을 찾습니다."),
    ("mailserver_tool", "메일 서버 설정", "Postfix와 Dovecot의 설정에서 남의 메일을 대신 보내 주는 곳과 비밀번호가 새는 곳을 찾습니다."),
    ("share_tool", "공유 폴더 설정", "Samba의 smb.conf와 NFS의 exports에서 아무나 읽거나 고칠 수 있는 폴더를 찾습니다."),
    ("sudo_tool", "sudo 설정", "sudoers 파일과 sudo -l의 결과에서, 일부만 허용하려다 관리자를 통째로 준 줄을 찾습니다."),
    ("unit_tool", "서비스 권한", "systemd 서비스 파일에서 뚫렸을 때 피해가 커지는 설정을 찾고 덧붙일 파일을 만들어 보여 줍니다."),
    ("ssh_tool", "SSH 열쇠", "서버에 등록된 열쇠와 접속 설정에서 약한 열쇠, 주인 모를 열쇠, 확인을 끈 설정을 찾습니다."),
    ("webroot_tool", "웹 서버 폴더", "파일 목록에서 올려진 실행 파일, 시각을 꾸민 코드, 누구나 받아 갈 수 있는 백업을 찾습니다."),
    ("backup_tool", "백업과 복구", "백업 스크립트와 백업 목록에서 막상 되돌리지 못할 까닭을 찾습니다."),
    ("mcp_tool", "AI 도구 연결", "AI 비서에 붙이는 도구 서버(MCP)의 설정과 도구 설명에 숨은 지시를 봅니다."),
    ("key_tool", "새어 나간 열쇠", "API 열쇠와 토큰이 어느 서비스의 것인지, 무엇을 할 수 있는지, 어떻게 끊는지 봅니다."),
    ("sso_tool", "로그인 연동", "OAuth 로그인 주소, 제공자 설정, SAML 응답에서 빠진 확인과 서명 바꿔치기를 찾습니다."),
    ("libs_tool", "설치된 라이브러리", "잠금 파일과 라이브러리 파일에서 낯선 주소, 악성 코드가 들어 있던 버전, 설치할 때 실행되는 것을 찾습니다."),
    ("repo_tool", "받은 저장소", "남이 준 프로젝트를 열거나 설치하기만 해도 실행되는 것과 숨긴 코드를 찾습니다."),
    ("extension_tool", "브라우저 확장 프로그램", "manifest.json의 권한을 풀이하고, 쿠키나 비밀번호를 내보내는 코드를 찾습니다."),
    ("token_tool", "쿠키와 JWT", "토큰을 풀어 내용과 약한 점을 보여 줍니다."),
    ("request_tool", "HTTP 요청", "요청이나 curl 명령에 담긴 비밀 값과 공격을 찾습니다."),
    ("random_tool", "무작위 값", "세션 번호나 쿠폰 번호를 여러 개 넣으면 다음 값을 짐작할 수 있는지 봅니다."),
    ("header_tool", "응답 헤더", "서버 응답의 헤더에서 빠진 보안 설정과 쿠키의 약한 점을 찾습니다."),
    ("securitytxt_tool", "security.txt", "취약점을 알릴 곳을 적는 파일을 만들고, 이미 있는 파일의 빠진 항목과 지난 날짜를 찾습니다."),
    ("integrity_tool", "스크립트 지문", "다른 사이트의 스크립트가 바뀌면 실행되지 않게 할 `integrity` 값을 만들고 확인합니다."),
    ("password_tool", "비밀번호와 해시", "얼마나 버티는지, 해시가 안전한 방식인지 봅니다."),
    ("cert_tool", "인증서", "HTTPS 인증서의 기간, 이름, 키의 세기를 봅니다."),
    ("regex_tool", "정규식", "짧은 글로 서버를 멈추게 할 수 있는지 봅니다."),
    ("code_checker", "서버 코드와 설정", "코드, 서버 설정, 라이브러리 목록에서 위험한 줄을 찾습니다."),
    ("report_tool", "보고할 취약점", "찾은 문제를 받는 사람이 바로 따라 해 볼 수 있는 보고서로 정리합니다."),
    ("page_analyzer", "웹 페이지 소스", "HTML에 드러난 비밀 값과 위험한 스크립트를 찾습니다."),
    ("log_checker", "접속 기록", "서버 기록에서 공격한 주소를 찾습니다."),
    ("port_tool", "열린 포트", "ss, netstat, docker ps의 결과에서 바깥에 열린 위험한 포트를 찾습니다."),
    ("firewall_tool", "방화벽 규칙", "iptables, ufw, AWS 보안 그룹의 규칙을 차례대로 따라가 인터넷에서 닿는 포트를 찾습니다."),
    ("container_tool", "도커", "docker inspect와 docker history의 결과에서 너무 넓은 권한과 이미지에 남은 비밀 값을 찾습니다."),
    ("perm_tool", "서버 권한", "ls -l, SUID 목록, sudo 규칙, 계정 목록에서 너무 넓게 열린 권한을 찾습니다."),
    ("account_tool", "계정 목록", "관리자 화면이나 클라우드에서 받은 목록에서 오래 쓰지 않은 관리자, 옛 도메인의 메일, 2단계 인증이 꺼진 계정을 찾습니다."),
    ("changes_tool", "달라진 것", "멀쩡할 때의 포트, 자동 실행, 권한 목록과 지금 것을 비교해 새로 생긴 것을 찾습니다."),
    ("login_log", "서버 로그인 기록", "SSH나 윈도우의 기록에서 비밀번호를 맞히고 들어온 사람과 그 뒤에 한 일을 찾습니다."),
    ("fire_log", "방화벽 기록", "ufw와 AWS VPC 흐름 기록에서 막히다가 통과한 접속과 수상하게 나간 접속을 찾습니다."),
    ("waf_log", "웹 방화벽 기록", "ModSecurity의 기록에서 적기만 한 공격, 막힌 뒤 지나간 요청, 멀쩡한 손님을 막은 규칙을 찾습니다."),
    ("csp_log", "CSP 위반 신고", "브라우저가 보낸 신고에서 잡음을 덜어 내고 끼어든 스크립트로 보이는 것을 찾습니다."),
    ("proxy_log", "나가는 웹 기록", "Squid 프록시의 기록에서 일정하게 되풀이되는 접속, 큰 업로드, 이상한 포트를 찾습니다."),
    ("dns_log", "DNS 질의 기록", "Pi-hole, dnsmasq, BIND의 기록에서 이름에 실어 내보낸 자료와 무작위 이름을 찾습니다."),
    ("mail_log", "메일 서버 기록", "Postfix와 Dovecot의 기록에서 빼앗긴 계정이 보낸 메일과 열린 서버를 찾습니다."),
    ("db_log", "데이터베이스 기록", "PostgreSQL과 MySQL의 기록에서 인젝션이 닿은 흔적과 통째로 읽거나 지운 표를 찾습니다."),
    ("run_log", "실행한 프로그램의 기록", "리눅스 auditd와 윈도우 이벤트에서 웹 서버가 띄운 셸과 그 뒤에 실행한 명령을 찾습니다."),
    ("history_log", "명령 기록", "bash, zsh, fish, PowerShell의 명령 기록에서 침입한 사람이 한 일과 남은 비밀번호를 찾습니다."),
    ("signin_log", "회사 계정의 로그인 기록", "Microsoft Entra, Okta, 구글 워크스페이스의 기록에서 뺏긴 계정의 흔적을 찾습니다."),
    ("app_log", "내 앱의 기록", "내가 만든 앱이 남긴 줄에서 비밀번호 대입, 번호를 올려 가며 본 정보, 가짜 줄을 찾습니다."),
    ("audit_log", "GitHub와 쿠버네티스 감사 기록", "공개로 바뀐 저장소, 꺼진 보호 규칙, 읽힌 비밀, 컨테이너 안에서 실행한 명령을 찾습니다."),
    ("log_ready", "기록 준비 안내", "사고가 나기 전에 켜 둘 기록과 설정, 보관 기간을 고른 것에 맞춰 보여 줍니다."),
    ("cloud_log", "클라우드 활동 기록", "AWS CloudTrail 기록에서 뺏긴 계정과 그 계정이 한 일을 찾습니다."),
    ("together", "여러 기록 함께", "접속 기록, 로그인 기록, 클라우드 기록, 패킷을 합쳐 같은 주소가 한 일을 시간표로 봅니다."),
    ("packets_auto", "패킷 캡처", "Wireshark 캡처나 브라우저 기록(HAR)을 분석합니다."),
]
# (주소에 쓰는 이름, 언제 쓰는지, 그때 쓰는 도구). 모든 도구가 꼭 한 묶음에 들어간다.
GROUPS = [
    ("mine", "내 계정을 지킬 때", ["vault_tool", "phone_tool", "browser_tool", "firefox_tool", "hosts_tool", "gitset_tool", "remote_tool", "scope_tool", "wallet_tool", "har_tool"]),
    ("received", "받은 것이 수상할 때", ["sms_tool", "url_tool", "qr_tool", "mail_check", "ics_tool", "macro_tool", "lnk_tool", "setfile_tool", "pdf_tool", "apk_tool", "profile_tool", "hwp_tool", "left_tool", "note_tool", "command_tool", "file_tool", "repo_tool", "sbom_tool", "libs_tool", "release_tool", "extension_tool", "mcp_tool"]),
    ("build", "내 사이트를 만들 때", ["code_checker", "ghrepo_tool", "page_analyzer", "applink_tool", "sourcemap_tool", "worker_tool", "metrics_tool", "header_tool", "cookie_tool", "cors_tool", "cache_tool", "https_tool", "mime_tool", "referrer_tool", "frame_tool", "filename_tool", "hashes_tool", "sealed_tool", "reply_tool", "ignore_tool", "env_tool", "pair_tool", "route_tool", "param_tool", "number_tool", "anchor_tool", "when_tool", "same_tool", "join_tool", "yaml_tool", "json_tool", "csv_tool", "address_tool", "zip_tool", "length_tool", "framing_tool", "html_tool", "cookieread_tool", "token_tool", "passkey_tool", "sso_tool", "random_tool", "request_tool", "password_tool", "regex_tool", "integrity_tool", "report_tool"]),
    ("server", "내 서버와 도메인을 지킬 때", ["port_tool", "signed_tool", "source_tool", "firewall_tool", "share_tool", "mailserver_tool", "process_tool", "nameserver_tool", "ctlog_tool", "dbgrant_tool", "router_tool", "windows_tool", "perm_tool", "sudo_tool", "unit_tool", "ssh_tool", "tfstate_tool", "task_tool", "vpn_tool", "webroot_tool", "container_tool", "account_tool", "startup_tool", "backup_tool", "changes_tool", "cert_tool", "dns_tool", "securitytxt_tool", "log_ready"]),
    ("incident", "공격받았는지 조사할 때", ["log_checker", "login_log", "signin_log", "git_log", "mailrules_tool", "waf_log", "sigma_tool", "csp_log", "fire_log", "dns_log", "proxy_log", "mail_log", "db_log", "cloud_log", "audit_log", "run_log", "history_log", "app_log", "together", "packets_auto", "key_tool"]),
]
CAPTURE = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
MAIL_HEAD = re.compile(r"^(?:from|to|subject|date|received|return-path|message-id|mime-version|dkim-signature|authentication-results|delivered-to|reply-to)[ \t]*:", re.I | re.M)
REQUEST = re.compile(r"curl(?:\.exe)?\s|[A-Z]{3,10} \S{1,4000} HTTP/\d", re.I)
DNS_RECORD = re.compile(r"""^[^\n<>{}()]{0,300}?\bv=(?:spf1\s|DMARC1\s*;|DKIM1\s*;)|\sIN\s+CAA\s+\d|^[ \t]*[\w*.-]{3,250}[ \t]+(?:\d{1,10}[ \t]+)?(?:IN[ \t]+)?CNAME[ \t]+[\w-]{1,63}\.""", re.M)
RESPONSE = re.compile(r"\A(?:HTTP/[\d.]{1,3} \d{3}\b|:?status:)|^(?:< )?(?:strict-transport-security|content-security-policy|x-content-type-options|x-frame-options|access-control-allow-origin)\s*:|^< HTTP/", re.I | re.M)
TOKEN = re.compile(r"(?:(?:set-)?cookie|authorization)\s*:|bearer\s|eyJ[\w-]{5,}\.[\w-]*\.", re.I)
COOKIES = re.compile(r"[\w.-]{1,80}=[^\s;=]{1,4000}={0,2}(?:;\s*[\w.-]{1,80}=[^\s;=]{1,4000}={0,2})*;?")
ADDRESS = re.compile(r"(?:[a-z][a-z0-9+.-]{1,20}|hxxps?)://|www\.|//|/\\|(?:javascript|data|vbscript|intent):|[\w-]{1,63}(?:\.[\w-]{1,63}){0,6}\.(?:com|net|org|kr|jp|cn|io|me|gg|app|dev|xyz|top|shop|site|info|biz|ly|test|example)(?:[/?#:]|\Z)", re.I)
MARKUP = re.compile(r"<(?:!doctype|html|head|body|form|script|div|a|img|input|iframe|meta|link|svg)\b", re.I)
TEMPLATE = re.compile(r"\{%|\{\{|<\?php|<\?=|<%")
CODE = re.compile(r"^[ \t]*(?:import\s+\w|from\s+[\w.]+\s+import\b|def\s+\w+\s*\(|class\s+\w+|function\b|(?:const|let|var)\s+\w|if\s*\(|return\b|@app\.|public\s+\w)|\w\([^)\n]{0,300}\)\s*;?\s*$|[;{}]\s*$", re.M)
REGEX = re.compile(r"\\[wdsbWDSB]|\(\?[:=!<P]|\[[^\]\s]{1,80}\][+*{?]|\A\^|[)\]][+*]\$?\Z")
ENCODED = re.compile(r"%[0-9a-f]{2}|&(?:#\d{1,7}|#x[0-9a-f]{1,6}|[a-z]{2,8});", re.I)


def is_log(text: str) -> bool:
    rows = [row for row in text[:20_000].split("\n") if row.strip()][:5]
    return bool(rows) and sum(map(is_row, rows)) * 2 >= len(rows)


def tool_for_log(text):
    """줄마다 시각이 있는 기록을 읽는 도구. 모르면 빈 글."""
    for tool, fits in (("mailrules_tool", is_mailrules), ("signin_log", is_signin_log), ("csp_log", is_csp_log), ("proxy_log", is_proxy_log), ("waf_log", is_waf_log), ("run_log", is_run_log), ("app_log", is_app_log), ("mail_log", is_mail_log), ("db_log", is_db_log), ("dns_log", is_dns_log), ("fire_log", is_fire_log), ("login_log", is_login_log), ("log_checker", is_log)):
        if fits(text):
            return tool
    return ""


def tools_in_boxes(text):
    """컨테이너의 기록이면 안에 든 기록마다 쓸 도구."""
    if "docker-entrypoint" in text[:5000] and not boxes(text[:5000]):  # docker logs를 앞머리 없이 저장한 것
        return [tool for tool in [tool_for_log(log_rows(text))] if tool]
    return [tool for _name, inner in boxes(text) if (tool := tool_for_log(log_rows(inner)))]


def tool_for_text(text: str) -> str:
    """붙여 넣은 글에 맞는 도구. 모르면 빈 글."""
    text = text.strip()
    single = "\n" not in text
    if is_ics(text):
        return "ics_tool"
    if is_sources(text):
        return "source_tool"
    if is_har(text):
        return "har_tool"
    if is_note(text):
        return "note_tool"
    if is_metrics(text):
        return "metrics_tool"
    if is_worker(text):
        return "worker_tool"
    if is_tasks(text):
        return "task_tool"
    if is_tfstate(text):
        return "tfstate_tool"
    if is_applink(text):
        return "applink_tool"
    if is_sourcemap(text):
        return "sourcemap_tool"
    if is_setfile(text):
        return "setfile_tool"
    if is_phone(text):
        return "phone_tool"
    if is_browser(text):
        return "browser_tool"
    if is_firefox(text):
        return "firefox_tool"
    if is_hosts(text):
        return "hosts_tool"
    if is_gitset(text):
        return "gitset_tool"
    if is_remote(text):
        return "remote_tool"
    if is_wallet(text):
        return "wallet_tool"
    if is_signed(text):
        return "signed_tool"
    if is_marked(text):
        return "sms_tool"
    if is_vault(text):
        return "vault_tool"
    if is_profile_text(text):
        return "profile_tool"
    if is_apk_text(text):
        return "apk_tool"
    if is_paper_text(text):
        return "hwp_tool"
    if is_office_text(text):
        return "left_tool"
    if is_pdf_text(text):
        return "pdf_tool"
    if is_shortcut_text(text):
        return "lnk_tool"
    if starts_itself(text):
        return "macro_tool"
    if is_qr_text(text):
        return "qr_tool"
    if is_git_log(text):
        return "git_log"
    if is_release(text):
        return "release_tool"
    if is_ignore(text):
        return "ignore_tool"
    if inside := tools_in_boxes(text[:2_000_000]):
        return inside[0]
    if is_zip_text(text):
        return "zip_tool"
    if is_csp_log(text):
        return "csp_log"
    if is_cors(text):
        return "cors_tool"
    if is_when(text):
        return "when_tool"
    if is_anchor(text):
        return "anchor_tool"
    if is_join(text):
        return "join_tool"
    if is_same(text):
        return "same_tool"
    if is_number(text):
        return "number_tool"
    if is_params(text):
        return "param_tool"
    if is_route(text):
        return "route_tool"
    if is_names(text):
        return "filename_tool"
    if is_frame(text):
        return "frame_tool"
    if is_referrer(text):
        return "referrer_tool"
    if is_mime(text):
        return "mime_tool"
    if is_https(text):
        return "https_tool"
    if is_cache(text):
        return "cache_tool"
    if is_cookies(text):
        return "cookie_tool"
    if is_sbom(text):
        return "sbom_tool"
    if is_passkey(text):
        return "passkey_tool"
    if is_sigma(text):
        return "sigma_tool"
    if is_waf_log(text):
        return "waf_log"
    if is_history(text):
        return "history_log"
    if is_vpn(text):
        return "vpn_tool"
    if is_unit(text):
        return "unit_tool"
    if is_sudo(text):
        return "sudo_tool"
    if is_share(text):
        return "share_tool"
    if is_process(text):
        return "process_tool"
    if is_ctlog(text):
        return "ctlog_tool"
    if is_ghrepo(text):
        return "ghrepo_tool"
    if is_dbgrant(text):
        return "dbgrant_tool"
    if is_router(text):
        return "router_tool"
    if is_windows(text):
        return "windows_tool"
    if is_nameserver(text):
        return "nameserver_tool"
    if is_mailserver(text):
        return "mailserver_tool"
    if is_ssh(text):
        return "ssh_tool"
    if is_mcp(text):
        return "mcp_tool"
    if is_repo(text):
        return "repo_tool"
    if lock_kind(text):
        return "libs_tool"
    if is_scope(text):
        return "scope_tool"
    if is_sso(text):
        return "sso_tool"
    if is_key(text):
        return "key_tool"
    if is_webroot(text):
        return "webroot_tool"
    if is_backup(text):
        return "backup_tool"
    if has_entities(text):
        return "file_tool"
    if is_manifest(text):
        return "extension_tool"
    if is_container(text):
        return "container_tool"
    if is_firewall(text):
        return "firewall_tool"
    if is_security_txt(text):
        return "securitytxt_tool"
    if is_sealed(text):
        return "sealed_tool"
    if is_hashes(text):
        return "hashes_tool"
    if kind_of(text[:400_000]):
        return "code_checker"
    if is_audit_log(text):
        return "audit_log"
    if is_cloud_log(text):
        return "cloud_log"
    if BLOCK.search(text[:200_000].encode("utf-8", "replace")) or text.startswith("-----BEGIN "):
        return "cert_tool"
    if is_perm_list(text):
        return "perm_tool"
    if is_startup_list(text):
        return "startup_tool"
    if looks_like_app(text):
        return "code_checker"
    if found := tool_for_log(text):
        return found
    if is_account_list(text):
        return "account_tool"
    if is_port_list(text):
        return "port_tool"
    if is_values(text):
        return "random_tool"
    if DNS_RECORD.search(text[:20_000]):
        return "dns_tool"
    if RESPONSE.search(text[:20_000]):
        return "header_tool"
    if has_keys(text) and not (CODE.search(text) or TEMPLATE.search(text)):
        return "key_tool"
    if is_command(text):
        return "command_tool"
    if REQUEST.match(text):
        return "framing_tool" if is_framing(text) else "request_tool"
    if len(MAIL_HEAD.findall(text[:20_000])) >= 3 and MAIL_HEAD.match(text):
        return "mail_check"
    if is_cookieread(text):
        return "cookieread_tool"
    if TOKEN.match(text) or single and "://" not in text and COOKIES.fullmatch(text) and not text.endswith("("):
        return "token_tool"
    if single and check_hash(text[:2000]):
        return "password_tool"
    if all(ADDRESS.match(row.strip()) for row in text.split("\n")[:20] if row.strip()) and text:
        return "url_tool"
    if MARKUP.search(text[:5000]) and re.match(r"\s*<", text) and not TEMPLATE.search(text):
        return "html_tool" if is_piece(text) else "page_analyzer"
    if is_piece(text) and not TEMPLATE.search(text):
        return "html_tool"
    if single and REGEX.search(text) and not CODE.search(text):
        return "regex_tool"
    if is_env(text):
        return "env_tool"
    if is_lengths(text):
        return "length_tool"
    if is_addresses(text):
        return "address_tool"
    if is_csv(text):
        return "csv_tool"
    if is_reply(text):
        return "reply_tool"
    if is_json(text):
        return "json_tool"
    if is_yaml(text):
        return "yaml_tool"
    if CODE.search(text) or TEMPLATE.search(text) or guess_lang(text) != "python":
        return "code_checker"
    if is_sms(text):
        return "sms_tool"
    return "url_tool" if find_addresses(text) and not single or re.search(r"(?:https?|hxxps?)://|www\.", text, re.I) else ""


def tool_for_file(name: str, data: bytes) -> str:
    """올린 파일에 맞는 도구. 어느 것에도 맞지 않으면 파일 살펴보기가 받는다."""
    if is_1pux(data) or b"\0" not in data[:2000] and is_vault(data.decode("utf-8", "replace")):
        return "vault_tool"
    if is_note_file(data):
        return "note_tool"
    if b"\0" not in data[:2000] and is_sources(data[:200_000].decode("utf-8", "replace")):
        return "source_tool"
    if is_profile(data):
        return "profile_tool"
    if is_apk(data):
        return "apk_tool"
    if is_paper(data):
        return "hwp_tool"
    end = name.lower().rpartition(".")[2]
    if data[:200].lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"{") and b"\0" not in data[:2000] and is_browser(data[:20_000_000].decode("utf-8-sig", "replace")):
        return "browser_tool"
    if (name.lower() in ("prefs.js", "user.js") or end == "js") and b"\0" not in data[:5000] and is_firefox(data[:20_000_000].decode("utf-8", "replace")):
        return "firefox_tool"
    if HOSTS_NAME.fullmatch(name) and b"\0" not in data[:5000] and is_hosts(data[:2_000_000].decode("utf-8-sig", "replace")):
        return "hosts_tool"
    if name.lower() in (".gitconfig", "gitconfig") and is_gitset(data[:1_000_000].decode("utf-8-sig", "replace")):
        return "gitset_tool"
    if end in ("txt", "log") and is_phone(data[:4_000_000].decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")):
        return "phone_tool"
    if end in ("prom", "txt", "metrics") and is_metrics(data[:2_000_000].decode("utf-8", "replace")):
        return "metrics_tool"
    if end in ("js", "mjs", "ts") and is_worker(data[:2_000_000].decode("utf-8", "replace")):
        return "worker_tool"
    if (end in ("tfstate", "json", "backup")) and is_tfstate(data.decode("utf-8", "replace")):
        return "tfstate_tool"
    if (end == "json" or name.lower().endswith("apple-app-site-association")) and is_applink(data[:2_000_000].decode("utf-8", "replace")):
        return "applink_tool"
    if end in ("map", "json") and is_sourcemap(data.decode("utf-8", "replace")):
        return "sourcemap_tool"
    if end in ("xml", "txt") and b"\0" not in data[:5000] and is_tasks(data[:200_000].decode("utf-8-sig", "replace")):
        return "task_tool"
    if end in ("rdp", "reg", "txt") and is_setfile(decoded(data[:100_000])):
        return "setfile_tool"
    if end in ("txt", "log", "trace", "csv") and is_remote(decoded(data[:100_000])):
        return "remote_tool"
    if data.startswith(CAPTURE) or end == "har" or re.match(rb'\s*\{\s*"log"\s*:\s*\{', data):
        return "packets_auto"
    if data[:1024].find(b"%PDF-") >= 0 and data[:2] != b"MZ":
        return "pdf_tool"
    if data.startswith(b"L\0\0\0\x01\x14\x02\0") or end == "url" and is_shortcut_text(data[:5000].decode("utf-8", "replace")):
        return "lnk_tool"
    if has_macro(name, data):
        return "macro_tool"
    if (re.fullmatch(r"\.env(?:\.[\w.-]{1,40})?", name.lower()) or end == "env") and b"\0" not in data[:5000]:
        return "env_tool"
    if data[:3000].lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"{") and is_release(data[:20_000_000].decode("utf-8-sig", "replace")):
        return "release_tool"
    if b"\0" not in data[:5000] and suffix(name) not in SUFFIXES and is_git_log(data[:20_000].decode("utf-8-sig", "replace")):
        return "git_log"
    if end == "txt" and is_ignore(data[:300_000].decode("utf-8-sig", "replace")):
        return "ignore_tool"
    if b"\0" not in data[:5000] and suffix(name) not in SUFFIXES and (inside := tools_in_boxes(data[:2_000_000].decode("utf-8-sig", "replace"))):
        return "together" if len(set(inside)) > 1 else inside[0]
    if b"\0" not in data[:5000] and suffix(name) not in SUFFIXES and is_waf_log(data[:300_000].decode("utf-8", "replace")):
        return "waf_log"
    if b"\0" not in data[:5000] and (HISTORY_NAME.fullmatch(name) or is_history(data[:20_000].decode("utf-8", "replace"))):
        return "history_log"
    if end in ("crt", "cer", "der", "p7b", "pem", "csr", "key") or BLOCK.search(data[:200_000]):
        return "cert_tool"
    if is_image(data):
        return "container_tool"
    if end in ("json", "jsonc", "toml") and is_mcp(data[:400_000].decode("utf-8", "replace")):
        return "mcp_tool"
    if end in ("tgz", "whl") or b"\0" not in data[:5000] and lock_kind(data[:5000].decode("utf-8", "replace")):
        return "libs_tool"
    if data.startswith(b"Cr24") or end in ("json", "txt") and is_manifest(data.decode("utf-8", "replace")):
        return "extension_tool"
    if is_container(data[:200_000].decode("utf-8", "replace")):
        return "container_tool"
    if b"\0" not in data[:5000] and end in ("txt", "json", "csv", "rules", "v4", "v6", "nft", "conf") and is_firewall(data[:200_000].decode("utf-8", "replace")):
        return "firewall_tool"
    if data.startswith(b"PK\x03\x04"):
        if splits(data):
            return "zip_tool"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as box:
                names = box.namelist()[:3000]
        except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
            names = []
        if any(n == "manifest.json" or n.endswith("/manifest.json") and n.count("/") == 1 for n in names):
            return "extension_tool"
        if any(re.search(r"(?:^|/)(?:\.vscode/tasks\.json|\.git/(?:config|hooks/)|\.devcontainer/|node_modules/)", n) for n in names):
            return "repo_tool"
        return "code_checker" if any(is_code(n) for n in names) and "[Content_Types].xml" not in names else "file_tool"
    if b"\0" not in data[:5000] and end in ("conf", "ovpn", "txt") and is_vpn(data[:300_000].decode("utf-8", "replace")):
        return "vpn_tool"
    if b"\0" not in data[:5000] and end in ("service", "conf", "txt") and is_unit(data[:300_000].decode("utf-8", "replace")):
        return "unit_tool"
    if b"\0" not in data[:5000] and (end in ("txt", "conf", "") or "." not in name) and is_sudo(data[:300_000].decode("utf-8", "replace")):
        return "sudo_tool"
    if b"\0" not in data[:5000] and (end in ("txt", "conf") or "." not in name) and is_share(data[:300_000].decode("utf-8", "replace")):
        return "share_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_cors(data[:200_000].decode("utf-8-sig", "replace")):
        return "cors_tool"
    if end in ("yml", "yaml") and b"\0" not in data[:5000] and is_yaml(data[:8001].decode("utf-8-sig", "replace")):
        return "yaml_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_join(data[:2000].decode("utf-8-sig", "replace")):
        return "join_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_same(data[:2000].decode("utf-8-sig", "replace")):
        return "same_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_when(data[:2000].decode("utf-8-sig", "replace")):
        return "when_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_anchor(data[:2000].decode("utf-8-sig", "replace")):
        return "anchor_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_number(data[:2000].decode("utf-8-sig", "replace")):
        return "number_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_params(data[:200_000].decode("utf-8-sig", "replace")):
        return "param_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_route(data[:200_000].decode("utf-8-sig", "replace")):
        return "route_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_names(data[:200_000].decode("utf-8-sig", "replace")):
        return "filename_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_frame(data[:200_000].decode("utf-8-sig", "replace")):
        return "frame_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_referrer(data[:200_000].decode("utf-8-sig", "replace")):
        return "referrer_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_mime(data[:200_000].decode("utf-8-sig", "replace")):
        return "mime_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_https(data[:200_000].decode("utf-8-sig", "replace")):
        return "https_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_cache(data[:200_000].decode("utf-8-sig", "replace")):
        return "cache_tool"
    if end == "txt" and b"\0" not in data[:5000] and is_cookies(data[:200_000].decode("utf-8-sig", "replace")):
        return "cookie_tool"
    if end in ("json", "txt", "cdx", "spdx") and b"\0" not in data[:5000] and is_sbom(data[:3_000_000].decode("utf-8-sig", "replace")):
        return "sbom_tool"
    if end in ("json", "txt") and b"\0" not in data[:5000] and is_passkey(data[:200_000].decode("utf-8-sig", "replace")):
        return "passkey_tool"
    if end in ("yml", "yaml", "txt") and b"\0" not in data[:5000] and is_sigma(data[:200_000].decode("utf-8-sig", "replace")):
        return "sigma_tool"
    if (end in ("txt", "log") or "." not in name) and b"\0" not in data[:5000] and is_process(data[:300_000].decode("utf-8-sig", "replace")):
        return "process_tool"
    if (end in ("txt", "json") or "." not in name) and b"\0" not in data[:5000] and is_ctlog(data[:400_000].decode("utf-8-sig", "replace")):
        return "ctlog_tool"
    if (end in ("txt", "json") or "." not in name) and b"\0" not in data[:5000] and is_ghrepo(data[:400_000].decode("utf-8-sig", "replace")):
        return "ghrepo_tool"
    if (end in ("txt", "log", "tsv") or "." not in name) and b"\0" not in data[:5000] and is_dbgrant(data[:300_000].decode("utf-8-sig", "replace")):
        return "dbgrant_tool"
    if (end in ("txt", "conf", "xml", "log") or "." not in name) and b"\0" not in data[:5000] and is_router(data[:300_000].decode("utf-8-sig", "replace")):
        return "router_tool"
    if (end in ("txt", "log") or "." not in name) and is_windows(data[:300_000].decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")):
        return "windows_tool"
    if b"\0" not in data[:5000] and (end in ("txt", "conf", "zone", "db", "options", "local", "default-zones") or "." not in name or name.startswith("db.")) and is_nameserver(data[:300_000].decode("utf-8", "replace")):
        return "nameserver_tool"
    if b"\0" not in data[:5000] and (end in ("txt", "conf", "cf") or "." not in name) and is_mailserver(data[:300_000].decode("utf-8", "replace")):
        return "mailserver_tool"
    if (suffix(name) in SUFFIXES or is_policy(data[:400_000].decode("utf-8", "replace"))) and b"\0" not in data[:5000]:
        return "code_checker"
    if b"\0" not in data[:5000] and is_audit_log(data[:60_000].decode("utf-8", "replace")):
        return "audit_log"
    if data.startswith(b"\x1f\x8b") and "cloudtrail" in name.lower() or b"\0" not in data[:5000] and is_cloud_log(data[:60_000].decode("utf-8", "replace")):
        return "cloud_log"
    if data.startswith(b"\x1f\x8b") and re.search(r"log", name, re.I):
        return "log_checker"
    if b"\0" not in data[:5000] and is_ssh(data[:200_000].decode("utf-8", "replace")):
        return "ssh_tool"
    if b"\0" not in data[:5000] and is_webroot(data[:60_000].decode("utf-8", "replace")):
        return "webroot_tool"
    if b"\0" not in data[:5000] and is_backup(data[:300_000].decode("utf-8", "replace")):
        return "backup_tool"
    if sniff(data) or b"\0" in data[:5000] or end in ("svg", "pdf"):
        return "file_tool"
    head = data[:20_000].decode("utf-8", "replace")
    if found := tool_for_log(head):
        return found
    if (end in ("csv", "tsv", "txt", "htpasswd", "bak", "") or name.endswith(("shadow", "htpasswd"))) and b"\0" not in data[:5000] and is_hashes(head):
        return "hashes_tool"
    if end == "ics" or is_ics(head):
        return "ics_tool"
    if end == "csv" and is_csv(data[:8001].decode("utf-8", "replace")) and not is_account_list(head):
        return "csv_tool"
    if end == "json" and is_reply(data[:400_000].decode("utf-8-sig", "replace")):
        return "reply_tool"
    if end == "json" and is_json(head):
        return "json_tool"
    if end in ("csv", "tsv", "txt") and is_account_list(head):
        return "account_tool"
    if end == "eml" or len(MAIL_HEAD.findall(head)) >= 3 and MAIL_HEAD.match(head):
        return "mail_check"
    return "file_tool"


def register(app):
    known = {tool[0]: tool for tool in TOOLS}
    app.add_template_global([(key, title, [known[name] for name in names]) for key, title, names in GROUPS], "tool_groups")

    @app.route("/tools/any", methods=["GET", "POST"])
    def any_tool():
        rows, error = [], None
        if request.method == "POST":
            sent, text = request.files.get("file"), request.form.get("text", "")
            if sent and sent.filename:
                return redirect(url_for(tool_for_file(sent.filename, sent.read())), 307)
            if not text.strip():
                error = "살펴볼 글을 붙여 넣거나 파일을 골라 주세요."
            elif tool := tool_for_text(text):
                return redirect(url_for(tool), 307)
            elif ENCODED.search(text) and len(text) <= 5000:
                rows = [r for r in transform(text.strip()) if "디코딩" in r[0] and not r[1].startswith("(") and r[1] != text.strip()]
            if not error and not rows:
                error = "어떤 종류인지 알아보지 못했습니다. 아래에서 맞는 도구를 골라 주세요. 비밀번호라면 비밀번호 도구에만 넣으세요."
        return render_template("any_tool.html", rows=rows, error=error)
