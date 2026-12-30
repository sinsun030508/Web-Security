"""웹 보안 실습 사이트.

/vulnerable/ 아래는 일부러 취약하게 만든 페이지이고, /safe/ 아래는 같은 기능을 고친 페이지다.
"""

import os
import re
import secrets
import sqlite3
import time
from threading import Lock

from flask import (
    Flask, abort, redirect, render_template, request, send_from_directory, session, url_for
)
from markupsafe import Markup, escape
from werkzeug.security import check_password_hash, generate_password_hash

from lab.more_labs15 import register as register_more_labs15
from lab.more_labs16 import register as register_more_labs16
from lab.more_labs17 import register as register_more_labs17
from lab.more_labs18 import register as register_more_labs18
from lab.more_labs19 import register as register_more_labs19
from lab.more_labs20 import register as register_more_labs20
from lab.more_labs21 import register as register_more_labs21
from lab.more_labs22 import register as register_more_labs22
from lab import (
    capture, deep, detect, learn, lessons, more_labs, more_labs2, more_labs3,
    more_labs4, more_labs5, more_labs6, more_labs7, more_labs8, more_labs9, more_labs10, more_labs11, more_labs12, more_labs13, more_labs14, quiz, scan_page, tools,
)
from lab.auto_page import register as register_auto_page
from lab.search import find as find_everywhere
from lab.code_check import register as register_code_check
from lab.code_cards import register as register_code_cards
from lab.code_routes import register as register_code_routes
from lab.code_compare import register as register_code_compare
from lab.code_practice import register as register_code_practice
from lab.code_quiz import register as register_code_quiz
from lab.db import create_db
from lab.filter_helper import register as register_filter_helper
from lab.any_tool import register as register_any_tool
from lab.case_study import register as register_case_study
from lab.app_log import register as register_app_log
from lab.signin_log import register as register_signin_log
from lab.run_log import register as register_run_log
from lab.history_log import register as register_history_log
from lab.audit_log import register as register_audit_log
from lab.log_ready import register as register_log_ready
from lab.cloud_log import register as register_cloud_log
from lab.login_log import register as register_login_log
from lab.together import register as register_together
from lab.changes_tool import register as register_changes_tool
from lab.command_tool import register as register_command_tool
from lab.respond import register as register_respond
from lab.startup_tool import register as register_startup_tool
from lab.task_tool import register as register_task_tool
from lab.extension_tool import register as register_extension_tool
from lab.perm_tool import register as register_perm_tool
from lab.container_tool import register as register_container_tool
from lab.port_tool import register as register_port_tool
from lab.cvss_tool import register as register_cvss_tool
from lab.exam import register as register_exam
from lab.report_tool import register as register_report_tool
from lab.site_checklist import register as register_site_checklist
from lab.cert_tool import register as register_cert_tool
from lab.db_log import register as register_db_log
from lab.dns_log import register as register_dns_log
from lab.csp_log import register as register_csp_log
from lab.proxy_log import register as register_proxy_log
from lab.dns_tool import register as register_dns_tool
from lab.file_tool import register as register_file_tool
from lab.header_tool import register as register_header_tool
from lab.account_tool import register as register_account_tool
from lab.fire_log import register as register_fire_log
from lab.waf_log import register as register_waf_log
from lab.firewall_tool import register as register_firewall_tool
from lab.integrity_tool import register as register_integrity_tool
from lab.securitytxt_tool import register as register_securitytxt_tool
from lab.trick_quiz import register as register_trick_quiz
from lab.url_tool import register as register_url_tool
from lab.harden import register as register_harden
from lab.learn_path import register as register_learn_path
from lab.today import register as register_today
from lab.log_check import register as register_log_check
from lab.missions import Missions
from lab.token_tool import register as register_token_tool
from lab.random_tool import register as register_random_tool
from lab.libs_tool import register as register_libs_tool
from lab.repo_tool import register as register_repo_tool
from lab.key_tool import register as register_key_tool
from lab.mcp_tool import register as register_mcp_tool
from lab.backup_tool import register as register_backup_tool
from lab.webroot_tool import register as register_webroot_tool
from lab.ssh_tool import register as register_ssh_tool
from lab.unit_tool import register as register_unit_tool
from lab.sudo_tool import register as register_sudo_tool
from lab.share_tool import register as register_share_tool
from lab.mailserver_tool import register as register_mailserver_tool
from lab.nameserver_tool import register as register_nameserver_tool
from lab.dbgrant_tool import register as register_dbgrant_tool
from lab.ghrepo_tool import register as register_ghrepo_tool
from lab.ctlog_tool import register as register_ctlog_tool
from lab.passkey_tool import register as register_passkey_tool
from lab.process_tool import register as register_process_tool
from lab.referrer_tool import register as register_referrer_tool
from lab.html_tool import register as register_html_tool
from lab.cookieread_tool import register as register_cookieread_tool
from lab.hashes_tool import register as register_hashes_tool
from lab.pair_tool import register as register_pair_tool
from lab.framing_tool import register as register_framing_tool
from lab.length_tool import register as register_length_tool
from lab.zip_tool import register as register_zip_tool
from lab.address_tool import register as register_address_tool
from lab.csv_tool import register as register_csv_tool
from lab.json_tool import register as register_json_tool
from lab.yaml_tool import register as register_yaml_tool
from lab.join_tool import register as register_join_tool
from lab.same_tool import register as register_same_tool
from lab.when_tool import register as register_when_tool
from lab.anchor_tool import register as register_anchor_tool
from lab.number_tool import register as register_number_tool
from lab.param_tool import register as register_param_tool
from lab.route_tool import register as register_route_tool
from lab.filename_tool import register as register_filename_tool
from lab.frame_tool import register as register_frame_tool
from lab.mime_tool import register as register_mime_tool
from lab.https_tool import register as register_https_tool
from lab.cache_tool import register as register_cache_tool
from lab.cors_tool import register as register_cors_tool
from lab.cookie_tool import register as register_cookie_tool
from lab.sbom_tool import register as register_sbom_tool
from lab.sigma_tool import register as register_sigma_tool
from lab.router_tool import register as register_router_tool
from lab.windows_tool import register as register_windows_tool
from lab.vpn_tool import register as register_vpn_tool
from lab.apk_tool import register as register_apk_tool
from lab.profile_tool import register as register_profile_tool
from lab.vault_tool import register as register_vault_tool
from lab.source_tool import register as register_source_tool
from lab.har_tool import register as register_har_tool
from lab.signed_tool import register as register_signed_tool
from lab.note_tool import register as register_note_tool
from lab.browser_tool import register as register_browser_tool
from lab.firefox_tool import register as register_firefox_tool
from lab.gitset_tool import register as register_gitset_tool
from lab.hosts_tool import register as register_hosts_tool
from lab.elastic_tool import register as register_elastic_tool
from lab.sysctl_tool import register as register_sysctl_tool
from lab.remote_tool import register as register_remote_tool
from lab.setfile_tool import register as register_setfile_tool
from lab.applink_tool import register as register_applink_tool
from lab.tfstate_tool import register as register_tfstate_tool
from lab.metrics_tool import register as register_metrics_tool
from lab.worker_tool import register as register_worker_tool
from lab.sourcemap_tool import register as register_sourcemap_tool
from lab.phone_tool import register as register_phone_tool
from lab.wallet_tool import register as register_wallet_tool
from lab.scope_tool import register as register_scope_tool
from lab.sms_tool import register as register_sms_tool
from lab.hwp_tool import register as register_hwp_tool
from lab.ics_tool import register as register_ics_tool
from lab.left_tool import register as register_left_tool
from lab.pdf_tool import register as register_pdf_tool
from lab.lnk_tool import register as register_lnk_tool
from lab.macro_tool import register as register_macro_tool
from lab.qr_tool import register as register_qr_tool
from lab.release_tool import register as register_release_tool
from lab.git_log import register as register_git_log
from lab.env_tool import register as register_env_tool
from lab.ignore_tool import register as register_ignore_tool
from lab.reply_tool import register as register_reply_tool
from lab.sealed_tool import register as register_sealed_tool
from lab.mailrules_tool import register as register_mailrules_tool
from lab.sso_tool import register as register_sso_tool
from lab.mail_log import register as register_mail_log
from lab.mail_check import register as register_mail_check
from lab.password_tool import register as register_password_tool
from lab.regex_check import register as register_regex_tool
from lab.request_tool import register as register_request_tool
from lab.page_analyze import register as register_page_analyzer
from lab.page_site import register as register_page_site
from lab.pcap_challenge import register as register_packet_challenge

# 없는 아이디도 해시를 비교하게 해서, 응답 시간으로 아이디 존재 여부를 알 수 없게 한다.
DUMMY_HASH = generate_password_hash("dummy")


def looks_like_attack(value: str) -> bool:
    """공격에 자주 쓰이는 글자가 있는지 보는 단순한 필터."""
    return "'" in value or "--" in value


def runs_script(value: str) -> bool:
    """도전 과제 채점용: 스크립트를 실행할 만한 HTML인지 대략 본다."""
    return bool(re.search(r"<script|<[a-z][^>]*\son\w+\s*=|javascript:", value, re.I))


def format_note(text: str) -> Markup:
    """해설의 `코드`와 **강조**를 HTML로 바꾼다. 나머지는 이스케이프한다."""
    html = re.sub(r"`([^`]+)`", r"<code>\1</code>", str(escape(text)))
    return Markup(re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", html))


def csrf_token() -> str:
    """세션마다 하나씩 만드는, 다른 사이트가 알 수 없는 값."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


# 한 SQL이 쓸 수 있는 최대 시간(초)
QUERY_SECONDS = 1.0
MAX_ROWS = 1000
# 요청 본문 크기 제한(넘으면 413). 파일 업로드만 더 크게 허용한다.
MAX_BODY = 500_000
MAX_UPLOAD = 5_000_000
MAX_CAPTURE = 20_000_000


def create_app(https: bool = False, progress_path: str | None = "") -> Flask:
    app = Flask(__name__)
    # 다른 도메인 이름으로 들어온 요청은 거부한다(DNS 리바인딩 방지).
    app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=https,
        MAX_CONTENT_LENGTH=MAX_BODY,
    )

    @app.before_request
    def allow_larger_uploads():
        # 본문을 읽기 전(CSRF 확인보다 먼저)에 정해야 적용된다.
        if request.path.endswith("/upload") or request.path in ("/code", "/code/routes"):
            request.max_content_length = MAX_UPLOAD
        elif request.path in ("/packets/auto", "/logs/signin", "/logs/git", "/tools/tasks", "/tools/qr", "/tools/macro", "/tools/shortcut", "/tools/pdf", "/tools/leftover", "/tools/hangul", "/tools/apk", "/tools/phone", "/tools/browser", "/tools/firefox", "/tools/hosts", "/tools/gitconfig", "/tools/remote", "/tools/sourcemap", "/tools/tfstate", "/tools/profile", "/tools/vault", "/tools/har", "/tools/notebook", "/tools/signedurl", "/tools/invite", "/tools/release", "/tools/mailrules", "/tools/sealed", "/tools/reply", "/tools/ignore", "/tools/mail", "/tools/file", "/tools/extension", "/tools/integrity", "/tools/accounts", "/tools/firewall", "/tools/container", "/tools/repo", "/tools/libs", "/tools/sso", "/tools/keys", "/tools/mcp", "/tools/backup", "/tools/webroot", "/tools/ssh", "/tools/vpn", "/tools/mailserver", "/tools/nameserver", "/tools/share", "/tools/sudo", "/tools/unit", "/tools/windows", "/tools/any", "/tools/zip", "/tools/sigma", "/tools/sbom", "/tools/passkey", "/logs/csp", "/logs/file", "/logs/login", "/logs/firewall", "/logs/waf", "/logs/dns", "/logs/proxy", "/logs/mail", "/logs/database", "/logs/audit", "/logs/run", "/logs/history", "/logs/app", "/logs/cloud", "/logs/together"):
            request.max_content_length = MAX_CAPTURE
    app.add_template_filter(format_note, "note")
    app.add_template_global(csrf_token)
    if progress_path == "":
        progress_path = os.path.join(app.instance_path, "progress.json")
        os.makedirs(app.instance_path, exist_ok=True)
    missions = Missions(progress_path)  # progress_path=None이면 저장하지 않는다(테스트)
    app.add_template_global(missions, "missions")

    def next_unsolved(key):
        """지금 실습 다음부터 한 바퀴 돌며, 아직 안 푼 첫 실습을 찾는다."""
        # 첫 화면과 같은 순서(초급 → 중급 → 고급)로 권한다.
        order = sorted(lessons.LABS, key=lambda lab: ("초급", "중급", "고급").index(lab.level))
        keys = [lab.key for lab in order]
        start = keys.index(key) + 1 if key in keys else 0
        for lab in order[start:] + order[:start]:
            if lab.key != key and lab.key not in missions.solved:
                return lab
        return None

    app.add_template_global(next_unsolved, "next_unsolved")
    db = create_db()
    lock = Lock()

    # 입력이 섞인 SQL이 끝나지 않거나 아주 큰 값을 만들면 사이트 전체가 멈추므로 제한한다.
    if hasattr(db, "setlimit"):  # Python 3.11 이상
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1_000_000)

    def query(sql, params=()):
        with lock:
            deadline = time.monotonic() + QUERY_SECONDS
            # 0이 아닌 값을 돌려주면 실행이 중단되고 sqlite3.OperationalError가 난다.
            db.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
            try:
                return db.execute(sql, params).fetchmany(MAX_ROWS)  # 줄 수도 제한
            finally:
                db.set_progress_handler(None, 0)

    def add_post(board):
        with lock, db:
            db.execute("INSERT INTO posts VALUES (?, ?)", (board, request.form.get("body", "")))

    @app.get("/")
    def index():
        tags = learn.owasp_tag_map()
        q = request.args.get("q", "").strip()[:50]
        word = q.lower()
        # 제목·설명·영문 이름·OWASP 번호 중 하나에 검색어가 있으면 보여 준다.
        shown = [lab for lab in lessons.LABS
                 if word in f"{lab.title} {lab.summary} {lab.key} {tags.get(lab.key, '')}".lower()]
        todo = request.args.get("todo") == "1"
        matched = len(shown)  # 안 푼 것만 거르기 전의 검색 결과 수
        if todo:
            shown = [lab for lab in shown if lab.key not in missions.solved]
        return render_template("index.html", labs=shown, total=len(lessons.LABS), q=q, todo=todo,
                               matched=matched, others=find_everywhere(q),
                               owasp_tags=tags)

    @app.post("/reset-progress")
    def reset_progress():
        missions.reset()
        return redirect(url_for("index"))

    @app.errorhandler(413)
    def too_large(_error):
        commands = {"/tools/container": "lab.image_file image.tar", "/packets/auto": "lab.pcap_auto capture.pcapng", "/logs/file": "lab.log_check access.log"}
        command = commands.get(request.path)
        return render_template("too_large.html", command=command and rf".venv\Scripts\python -m {command}"), 413

    @app.before_request
    def check_csrf_token():
        # 일부러 취약하게 둔 페이지만 빼고, 모든 POST 요청에서 토큰을 확인한다.
        if request.method == "POST" and not request.path.startswith("/vulnerable/"):
            sent = request.form.get("csrf_token", "")
            if not secrets.compare_digest(sent.encode(), csrf_token().encode()):
                abort(400, "CSRF 토큰이 없거나 틀려서 요청을 거부했습니다.")

    # ---- SQL 인젝션: 로그인 ----

    @app.route("/vulnerable/login", methods=["GET", "POST"])
    def vulnerable_login():
        sql = user = error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            # 취약: 입력값을 SQL 문장에 그대로 이어 붙인다.
            sql = (
                "SELECT username FROM users_plain "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            try:
                rows = query(sql)
                user = rows[0]["username"] if rows else None
            except (sqlite3.Error, sqlite3.Warning) as exc:
                error = str(exc)  # 취약: DB 오류 내용을 사용자에게 보여준다.
            if user == "admin" and password != "S3cret-admin!":
                missions.solve("login")
        return render_template(
            "login.html", safe=False, sql=sql, user=user, error=error, lesson=lessons.LOGIN
        )

    @app.route("/safe/login", methods=["GET", "POST"])
    def safe_login():
        sql = user = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            # 안전: 입력값은 ? 자리에 값으로만 전달되어 SQL 문법으로 해석되지 않는다.
            sql = "SELECT username, password_hash FROM users_hashed WHERE username = ?"
            rows = query(sql, (username,))
            stored = rows[0]["password_hash"] if rows else DUMMY_HASH
            if check_password_hash(stored, password) and rows:
                user = rows[0]["username"]
        return render_template(
            "login.html", safe=True, sql=sql, user=user, error=None, lesson=lessons.LOGIN
        )

    # ---- 반사형 XSS: 검색 ----

    def search(safe):
        q = request.args.get("q", "")
        products = [r["name"] for r in query("SELECT name FROM products WHERE public = 1")
                    if q in r["name"]]
        if not safe and runs_script(q):
            missions.solve("search")
        return render_template(
            "search.html", safe=safe, q=q, products=products, lesson=lessons.SEARCH
        )

    @app.get("/vulnerable/search")
    def vulnerable_search():
        return search(safe=False)

    @app.get("/safe/search")
    def safe_search():
        return search(safe=True)

    # ---- 저장형 XSS: 게시판 ----

    def board(name, endpoint):
        if request.method == "POST":
            add_post(name)
            if name == "vulnerable" and runs_script(request.form.get("body", "")):
                missions.solve("board")
            return redirect(url_for(endpoint))
        posts = [r["body"] for r in query("SELECT body FROM posts WHERE board = ?", (name,))]
        return render_template(
            "board.html", safe=name == "safe", posts=posts, lesson=lessons.BOARD
        )

    @app.route("/vulnerable/board", methods=["GET", "POST"])
    def vulnerable_board():
        return board("vulnerable", "vulnerable_board")

    @app.route("/safe/board", methods=["GET", "POST"])
    def safe_board():
        return board("safe", "safe_board")

    # ---- GET만 검사하는 필터와 POST 우회: 상품 조회 ----

    @app.route("/vulnerable/filter", methods=["GET", "POST"])
    def vulnerable_filter():
        sql = error = None
        blocked = False
        products = []
        if "name" in request.values:
            # 취약: 필터는 GET 값만 보는데, 아래에서는 POST 값도 사용한다.
            if looks_like_attack(request.args.get("name", "")):
                blocked = True
            else:
                name = request.values.get("name", "")
                sql = f"SELECT name FROM products WHERE public = 1 AND name = '{name}'"
                try:
                    products = [r["name"] for r in query(sql)]
                    if "미공개 신제품" in products:
                        missions.solve("filter")
                except (sqlite3.Error, sqlite3.Warning) as exc:
                    error = str(exc)
        return render_template(
            "filter.html", safe=False, sql=sql, blocked=blocked, products=products,
            error=error, lesson=lessons.FILTER
        )

    @app.route("/safe/filter", methods=["GET", "POST"])
    def safe_filter():
        sql = None
        products = []
        if "name" in request.values:
            name = request.values.get("name", "")
            sql = "SELECT name FROM products WHERE public = 1 AND name = ?"
            products = [r["name"] for r in query(sql, (name,))]
        return render_template(
            "filter.html", safe=True, sql=sql, blocked=False, products=products,
            error=None, lesson=lessons.FILTER
        )

    # ---- Wireshark: HTTP와 HTTPS 비교 ----

    @app.get("/wireshark")
    def wireshark():
        return render_template("wireshark.html")

    @app.get("/captures/sample-login.pcap")
    def sample_capture():
        # 연습용 캡처 파일을 내려받게 한다. captures 폴더 밖은 보내지 않는다.
        folder = os.path.join(app.root_path, "captures")
        return send_from_directory(folder, "sample-login.pcap", as_attachment=True)

    @app.get("/captures/sample-attack.pcap")
    def attack_capture():
        folder = os.path.join(app.root_path, "captures")
        return send_from_directory(folder, "sample-attack.pcap", as_attachment=True)

    @app.get("/captures/sample-http3.pcapng")
    def http3_capture():
        folder = os.path.join(app.root_path, "captures")
        return send_from_directory(folder, "sample-http3.pcapng", as_attachment=True)

    more_labs.register(app, query, missions)
    more_labs2.register(app, query, missions)
    more_labs3.register(app, query, missions)
    more_labs4.register(app, query, missions)
    more_labs5.register(app, query, missions)
    more_labs6.register(app, query, missions)
    more_labs7.register(app, query, missions)
    more_labs8.register(app, query, missions)
    more_labs9.register(app, query, missions)
    register_more_labs15(app, query, missions)
    register_more_labs16(app, query, missions)
    more_labs10.register(app, query, missions)
    more_labs11.register(app, query, missions)
    more_labs12.register(app, query, missions)
    more_labs13.register(app, query, missions)
    more_labs14.register(app, query, missions)
    register_more_labs17(app, query, missions)
    register_more_labs18(app, query, missions)
    register_more_labs19(app, query, missions)
    register_more_labs20(app, query, missions)
    register_more_labs21(app, query, missions)
    register_more_labs22(app, query, missions)
    scan_page.register(app)
    learn.register(app)
    detect.register(app)
    tools.register(app)
    quiz.register(app)
    deep.register(app, query)
    capture.register(app)
    register_auto_page(app)
    register_page_analyzer(app)
    register_page_site(app)
    register_packet_challenge(app)
    register_filter_helper(app)
    register_token_tool(app)
    register_random_tool(app)
    register_repo_tool(app)
    register_sso_tool(app)
    register_key_tool(app)
    register_mcp_tool(app)
    register_backup_tool(app)
    register_webroot_tool(app)
    register_ssh_tool(app)
    register_unit_tool(app)
    register_sudo_tool(app)
    register_share_tool(app)
    register_mailserver_tool(app)
    register_nameserver_tool(app)
    register_windows_tool(app)
    register_router_tool(app)
    register_passkey_tool(app)
    register_process_tool(app)
    register_cors_tool(app)
    register_cache_tool(app)
    register_https_tool(app)
    register_mime_tool(app)
    register_frame_tool(app)
    register_filename_tool(app)
    register_route_tool(app)
    register_param_tool(app)
    register_number_tool(app)
    register_anchor_tool(app)
    register_when_tool(app)
    register_same_tool(app)
    register_join_tool(app)
    register_yaml_tool(app)
    register_json_tool(app)
    register_csv_tool(app)
    register_address_tool(app)
    register_zip_tool(app)
    register_length_tool(app)
    register_framing_tool(app)
    register_pair_tool(app)
    register_hashes_tool(app)
    register_cookieread_tool(app)
    register_html_tool(app)
    register_referrer_tool(app)
    register_cookie_tool(app)
    register_sbom_tool(app)
    register_sigma_tool(app)
    register_ctlog_tool(app)
    register_ghrepo_tool(app)
    register_dbgrant_tool(app)
    register_vpn_tool(app)
    register_apk_tool(app)
    register_profile_tool(app)
    register_vault_tool(app)
    register_source_tool(app)
    register_har_tool(app)
    register_signed_tool(app)
    register_note_tool(app)
    register_scope_tool(app)
    register_wallet_tool(app)
    register_phone_tool(app)
    register_browser_tool(app)
    register_firefox_tool(app)
    register_hosts_tool(app)
    register_gitset_tool(app)
    register_elastic_tool(app)
    register_sysctl_tool(app)
    register_remote_tool(app)
    register_setfile_tool(app)
    register_sourcemap_tool(app)
    register_applink_tool(app)
    register_tfstate_tool(app)
    register_worker_tool(app)
    register_metrics_tool(app)
    register_sms_tool(app)
    register_hwp_tool(app)
    register_ics_tool(app)
    register_left_tool(app)
    register_pdf_tool(app)
    register_lnk_tool(app)
    register_macro_tool(app)
    register_qr_tool(app)
    register_release_tool(app)
    register_git_log(app)
    register_env_tool(app)
    register_ignore_tool(app)
    register_reply_tool(app)
    register_sealed_tool(app)
    register_mailrules_tool(app)
    register_libs_tool(app)
    register_mail_check(app)
    register_password_tool(app)
    register_request_tool(app)
    register_regex_tool(app)
    register_file_tool(app)
    register_url_tool(app)
    register_cert_tool(app)
    register_any_tool(app)
    register_dns_tool(app)
    register_header_tool(app)
    register_securitytxt_tool(app)
    register_integrity_tool(app)
    register_firewall_tool(app)
    register_fire_log(app)
    register_waf_log(app)
    register_dns_log(app)
    register_csp_log(app)
    register_proxy_log(app)
    register_mail_log(app)
    register_db_log(app)
    register_audit_log(app)
    register_run_log(app)
    register_history_log(app)
    register_app_log(app)
    register_signin_log(app)
    register_log_ready(app)
    register_account_tool(app)
    register_case_study(app, missions)
    register_site_checklist(app)
    register_login_log(app)
    register_cloud_log(app)
    register_together(app)
    register_port_tool(app)
    register_extension_tool(app)
    register_perm_tool(app)
    register_container_tool(app)
    register_command_tool(app)
    register_changes_tool(app)
    register_startup_tool(app)
    register_task_tool(app)
    register_respond(app)
    register_cvss_tool(app)
    register_report_tool(app)
    register_exam(app)
    register_trick_quiz(app)
    register_code_check(app)
    register_code_quiz(app, missions)
    register_code_practice(app, missions)
    register_code_compare(app)
    register_code_routes(app)
    register_code_cards(app)
    register_learn_path(app, missions)
    register_today(app, missions)
    register_log_check(app)
    register_harden(app)

    @app.after_request
    def security_headers(response):
        # 클릭재킹 시연 페이지는 안쪽 창(iframe)을 보여 줘야 하므로 frame-src 'self'를 허용한다.
        # 자기 자신은 남의 창에 들어가지 않도록 frame-ancestors 'none'은 유지한다.
        if request.path == "/clickjack-demo":
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "frame-src 'self'; frame-ancestors 'none'"
            )
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        # 취약 페이지를 뺀 모든 페이지에, 이스케이프가 뚫려도 스크립트 실행을 막는 2차 방어선을 둔다.
        elif not request.path.startswith("/vulnerable/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'self'; form-action 'self'; "
                "base-uri 'none'; frame-ancestors 'none'"
            )
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        return response

    return app
