"""서버 상태 숫자 살펴보기: /metrics(프로메테우스 모양)에 숫자와 함께 나가는 토큰, 개인정보, 안쪽 이름을 찾는다.

주소에 접속하지 않는다. 넣은 글은 저장하지 않는다.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from flask import render_template, request

from lab.har_clean import random_like
from lab.key_tool import letters, look_keys
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ROWS, MAX_LISTED, MANY = 10_000_000, 300_000, 12, 100
ROW = re.compile(r"([a-zA-Z_:][\w:.]{0,300})(\{.*\})?[ \t]{1,20}([+-]?(?:[\d.]+(?:[eE][+-]?\d+)?|[Ii]nf|[Nn]a[Nn]))(?=[ \t\r]|$)")
LABEL = re.compile(r"([a-zA-Z_][\w.]{0,200})\s{0,3}=\s{0,3}\"((?:\\.|[^\"\\]){0,5000})\"")
PATH_NAME = re.compile(r"(?i)^(?:path|uri|url|route|endpoint|handler|request_?(?:path|uri|url)|http_?(?:path|route|target|url)|url_path|page|resource|exported_endpoint|view)$")
MAIL = re.compile(r"(?i)\b[\w.+-]{1,64}@(?!sha\d)(?:[a-z0-9-]{1,60}\.){1,4}[a-z]{2,20}\b")
PHONE = re.compile(r"(?<!\d)01[016789]-?\d{3,4}-?\d{4}(?!\d)")
PERSON_NAME = re.compile(r"(?i)^(?:user|user_?name|user_?id|login|account|account_?id|customer|customer_?id|member|member_?id|email)$")
SYSTEM_USER = re.compile(r"(?i)^(?:root|system|admin|nobody|www-data|nginx|postgres|mysql|redis|daemon|default|unknown|anonymous|none|exporter|monitor\w*|replica\w*|_?system|kube\w*|.*serviceaccount.*|.*\$.*|<.*>|\d{1,4}|)$")
VISITOR = re.compile(r"(?i)^(?:remote_?(?:ip|addr\w*)|client_?(?:ip|addr\w*)|source_?ip|src_?ip|visitor_?ip|user_?agent)$")
SECRET_QUERY = re.compile(r"(?i)([?&;](?:token|access_token|id_token|code|key|api_?key|secret|password|session|sid|sig|signature)=)([^&\s]{6,2000})")
SECRET_PATH = re.compile(r"(?i)(/(?:reset|reset-password|password|verify|confirm|activate|invite|invitation|magic|unsubscribe|share|token|download|webhooks?|hooks?)/)([\w.~=-]{16,500})(?=[/?]|$)")
NUMBERS = re.compile(r"(?i)(?:^|_)(?:orders|revenue|sales|payments?|refunds?|signups?|customers|coupons?|withdrawals?|deposits?|invoices?|patients|bookings?)(?:_|$)")
DOOR = re.compile(r"(?i)/(?:[\w-]{0,20}[-_])?(?:admin|internal|debug|backoffice|staff|actuator|graphiql|swagger|console|pprof)(?=[/\"{?*]|$)")
INNER = re.compile(r"(?i)\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|[\w-]{1,60}(?:\.[\w-]{1,60}){0,4}\.(?:internal|local|lan|corp|intra|svc|cluster\.local))\b(?!/\d)")
VERSION = re.compile(r"(?i)(?:^|_)(?:info|build_info|version_info|version)$")
KINDS = (("node_", "서버 컴퓨터(node_exporter)"), ("windows_", "윈도우 서버"), ("mysql_", "MySQL"), ("pg_", "PostgreSQL"), ("redis_", "Redis"), ("mongodb_", "MongoDB"), ("nginx_", "nginx"), ("jvm_", "자바"), ("go_", "Go 프로그램"), ("python_", "파이썬"), ("nodejs_", "Node.js"),
         ("dotnet_", ".NET"), ("process_", "프로그램 하나의 자원"), ("kube_", "쿠버네티스"), ("container_", "컨테이너(cAdvisor)"), ("etcd_", "etcd"), ("rabbitmq_", "RabbitMQ"), ("kafka_", "Kafka"), ("http_", "웹 요청"))


@dataclass
class Looked:
    facts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    kinds: list = field(default_factory=list)
    labels: list = field(default_factory=list)  # (숫자의 이름, 이름표, 서로 다른 값의 수)

    def add(self, severity, title, proof, why, fix):
        proof = list(dict.fromkeys(clean(str(p), 240) for p in proof))
        self.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))


def read_metrics(text):
    """(이름, {이름표: 값}, 수) 한 줄씩."""
    for row in text.split("\n")[:MAX_ROWS]:
        if row.startswith("#") or len(row) > 20_000:
            continue
        if m := ROW.match(row.strip()):
            yield m[1], dict(LABEL.findall(m[2])) if m[2] else {}, m[3]


def veiled(value):
    """토큰과 메일을 가린 값. 길고 뒤섞인 글자는 무엇이든 가린다."""
    value = SECRET_QUERY.sub(r"\1****", value)
    value = SECRET_PATH.sub(lambda m: m[1] + ("****" if hides(m[2]) else m[2]), value)
    value = MAIL.sub(lambda m: m[0][0] + "****@" + m[0].partition("@")[2], value)
    value = PHONE.sub("010-****-****", value)
    return re.sub(r"[\w+=.-]{20,}", lambda m: "****" if hides(m[0]) else m[0], value)


def hides(word):
    return bool(re.search(r"\d", word)) and bool(re.search(r"[A-Za-z]", word)) and (random_like(word) or bool(re.fullmatch(r"[0-9a-f]{24,}|eyJ[\w.-]{20,}", word, re.I)))


def secret_in(name, value):
    if m := SECRET_QUERY.search(value):
        return not re.fullmatch(r"\W{0,3}(?:redacted|hidden|x{3,}|\*+)\W{0,3}", m[2], re.I)
    if (m := SECRET_PATH.search(value)) and hides(m[2]):
        return True
    if re.search(r"(?i)hash|_id$|name", name) and "session" not in name.lower():
        return False
    return bool(re.search(r"(?i)(?:^|_)(?:token|api_?key|secret|password|session(?:_?id)?|authorization)$", name)) and len(value) >= 12 and hides(value)


def look_metrics(text):
    if not text.strip():
        raise ValueError("`/metrics`를 열어 나온 글을 붙여 넣거나 파일로 올리세요.")
    if len(text) > MAX_TEXT:
        raise ValueError("너무 큽니다. 10MB까지 읽습니다.")
    rows = list(read_metrics(text))
    if not rows or not is_metrics(text):
        raise ValueError("프로메테우스 모양이 아닌 것 같습니다. `http_requests_total{path=\"/\"} 42`처럼 이름과 수가 한 줄씩 있어야 합니다. HTML이 나왔다면 로그인 화면으로 넘어간 것이니 그것은 좋은 상태입니다.")
    out, names = Looked(), Counter(name for name, _l, _v in rows)
    out.kinds = [title for start, title in KINDS if any(n.startswith(start) for n in names)]
    out.facts = [("숫자의 종류", f"{len(names):,}가지"), ("줄 수", f"{len(rows):,}줄"), ("이름표", f"{len({k for _n, labels, _v in rows for k in labels}):,}가지")]
    look_values(rows, text, out)
    look_many(rows, out)
    look_rest(rows, out)
    if len(rows) >= MAX_ROWS - 1000:
        out.notes.append(f"너무 길어 처음 {MAX_ROWS:,}줄만 보았습니다.")
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return out


def look_values(rows, text, out):
    secrets, people, visitors = [], [], []
    told = set()
    for name, labels, _value in rows:
        for label, value in labels.items():
            if (label, value) in told or label in ("le", "quantile", "id", "image"):
                continue
            told.add((label, value))
            shown = f'{name}{{{label}="{veiled(value)}"}}'
            if secret_in(label, value):
                secrets.append(shown)
            elif MAIL.search(value) or PHONE.search(value):
                people.append(shown)
            elif PERSON_NAME.match(label) and not SYSTEM_USER.match(value) and not re.match(r"(?:node|mysql|pg|kube|container|windows|redis|mongodb)_", name):
                people.append(f'{name}{{{label}="…"}}')
            elif VISITOR.match(label) and value and not INNER.fullmatch(value):
                visitors.append(f'{name}{{{label}="…"}}')
    secrets += [f"{key.lines[0]}행  {key.shape.name} {key.shown}" for key in look_keys(text[:2_000_000]).keys if key.severity == HIGH]
    if secrets:
        out.add(HIGH, "이름표에 토큰이나 비밀 값이 들어 있음", secrets, "주소를 통째로 이름표로 쓰면 비밀번호 재설정 링크나 로그인 코드까지 담깁니다. 이 화면을 볼 수 있는 사람은 **남의 링크를 먼저 눌러** 계정을 가져갈 수 있습니다. 한 번 담긴 값은 프로그램을 다시 켤 때까지 남고, 숫자를 모으는 서버에는 몇 주 동안 남습니다.",
                "주소 대신 **경로의 틀**(`/reset/{token}`)을 이름표로 씁니다. 지금 보이는 링크와 토큰은 모두 끊습니다. 모으는 서버에 저장된 것도 지웁니다.")
    if people:
        out.add(MIDDLE, "이름표로 사람을 알아볼 수 있음", people, "누가 언제 무엇을 했는지 숫자로 따라갈 수 있습니다. 숫자를 모으는 서버와 그래프 화면은 대개 데이터베이스보다 보는 사람이 많습니다.", "사람을 나누는 이름표를 뺍니다. 한 사람의 일을 찾는 것은 숫자가 아니라 기록(로그)의 일입니다.")
    if visitors:
        out.add(LOW, "방문자의 주소나 브라우저 이름을 이름표로 씀", visitors, "값을 보내는 쪽이 마음대로 정할 수 있어 줄이 끝없이 늘어납니다. IP 주소는 개인정보로 다룰 때도 많습니다.", "이름표에서 뺍니다. 필요하면 나라나 큰 갈래로만 나눕니다.")


def look_many(rows, out):
    """한 숫자에서 이름표의 값이 너무 여러 가지인 것."""
    seen = defaultdict(set)
    for name, labels, _value in rows:
        name = re.sub(r"_(?:bucket|sum|count|created)$", "", name)
        for label, value in labels.items():
            if label not in ("le", "quantile"):
                seen[name, label].add(value)
    counted = sorted(((len(v), n, k) for (n, k), v in seen.items()), reverse=True)
    out.labels = [(clean(n, 100), clean(k, 60), c) for c, n, k in counted[:12] if c > 1]
    raw = [(c, n, k) for c, n, k in counted if PATH_NAME.match(k) and c >= 20 and sum(bool(re.search(r"/(?:\d{2,}|[0-9a-f]{8}-[0-9a-f-]{20,}|[0-9a-f]{16,})(?=[/?]|$)", v)) for v in seen[n, k]) * 3 >= c]
    many = [(c, n, k) for c, n, k in counted if c >= MANY and (PATH_NAME.match(k) or VISITOR.match(k) or PERSON_NAME.match(k)) and (c, n, k) not in raw]
    if raw or many:
        out.add(MIDDLE, "보내는 사람이 줄을 끝없이 늘릴 수 있음", [f'{n}의 {k}: {c:,}가지' for c, n, k in raw + many], "이름표의 값이 하나 늘 때마다 메모리에 줄이 하나씩 생기고 지워지지 않습니다. 없는 주소를 마구 부르기만 해도 **서버의 메모리가 차서 멈춥니다.**", "틀에 맞는 주소만 이름표로 쓰고, 맞지 않는 것은 모두 `other` 하나로 모읍니다.")


def look_rest(rows, out):
    money, doors, inner, versions, told = [], [], [], [], set()
    for name, labels, value in rows:
        if NUMBERS.search(name) and not re.match(r"(?:go|kube|node|container|mysql|pg|redis|kafka|rabbitmq|jvm|etcd|mongodb|prometheus)_", name) and not name.endswith(("_bucket", "_created")) and float(value.lower().replace("nan", "0")) not in (0, float("inf"), float("-inf")):
            money.append(f"{name}" + ("{…}" if labels else "") + f" {value}")
        for label, text in labels.items():
            if (label, text) in told:
                continue
            told.add((label, text))
            if PATH_NAME.match(label) and DOOR.search(text):
                doors.append(veiled(text)[:120])
            inner += INNER.findall(text[:500])
        if VERSION.search(name) and labels:
            found = [f"{k}={v}" for k, v in labels.items() if re.search(r"(?i)version|release|commit|revision|branch|image", k) and v]
            if found:
                versions.append(f"{name}  {', '.join(veiled(f) for f in found[:4])}")
    if money:
        out.add(MIDDLE, "사업의 숫자가 보임", money, "10분마다 한 번씩 열어 보면 하루의 주문과 매출을 정확히 셀 수 있습니다. 경쟁하는 가게가 가장 보고 싶어 하는 것입니다.", "바깥에서 열리지 않게 막습니다. 안에서 볼 사람도 정합니다.")
    if doors or inner or versions:
        proof = [f"관리용 주소: {', '.join(list(dict.fromkeys(doors))[:6])}"] * bool(doors) + [f"안쪽 이름: {', '.join(list(dict.fromkeys(inner))[:8])}"] * bool(inner) + list(dict.fromkeys(versions))[:6]
        out.add(LOW, "우리 시스템의 지도가 됨", proof, "비밀 값은 아니지만 쓰는 프로그램의 버전과 안쪽 서버의 이름, 숨겨 둔 주소를 한 번에 알려 줍니다.", "바깥에서 열리지 않게 하면 함께 해결됩니다. 숨긴 주소마다 권한을 확인하는지도 봅니다.")


def is_metrics(text):
    """프로메테우스 모양의 글인가."""
    if not isinstance(text, str):
        return False
    head = text[:200_000]
    if not re.search(r"^# (?:TYPE|HELP|UNIT) [a-zA-Z_:][\w:.]{0,300}(?: |$)", head, re.M):
        # 설명 줄을 뺀 조각: 이름표가 붙은 줄이 거의 전부여야 한다
        rows = [r for r in head.split("\n")[:200] if r.strip() and not r.startswith("#")]
        return len(rows) >= 1 and all(ROW.fullmatch(r.strip().partition(" # ")[0]) or ROW.match(r.strip()) and "{" in r for r in rows) and sum("{" in r and '="' in r for r in rows) * 2 >= len(rows)
    return any(ROW.match(r.strip()) for r in head.split("\n")[:5000] if not r.startswith("#"))


def shop_metrics():
    first, second = letters(32, 1391), letters(32, 1392)
    return f"""\
# HELP http_requests_total Total HTTP requests.
# TYPE http_requests_total counter
http_requests_total{{method="GET",path="/",status="200"}} 48210
http_requests_total{{method="GET",path="/reset/{first}",status="200"}} 1
http_requests_total{{method="GET",path="/reset/{second}",status="200"}} 1
http_requests_total{{method="GET",path="/admin/refunds",status="403"}} 6
http_requests_total{{method="POST",path="/api/login",status="200"}} 1902
# HELP login_failures_total Failed logins.
# TYPE login_failures_total counter
login_failures_total{{user="minji@example.com"}} 4
# HELP shop_orders_total Orders placed.
# TYPE shop_orders_total counter
shop_orders_total{{pay="card"}} 1284
# HELP shop_revenue_won_total Revenue.
# TYPE shop_revenue_won_total counter
shop_revenue_won_total 3.9127e+07
# TYPE db_pool_connections gauge
db_pool_connections{{host="db-main.shop.internal"}} 12
# TYPE python_info gauge
python_info{{implementation="CPython",major="3",minor="12",patchlevel="4",version="3.12.4"}} 1.0
"""


GOOD = """\
# HELP http_requests_total Total HTTP requests.
# TYPE http_requests_total counter
http_requests_total{method="GET",route="/",status="200"} 48210
http_requests_total{method="GET",route="/reset/{token}",status="200"} 2
http_requests_total{method="GET",route="other",status="404"} 311
# HELP login_failures_total Failed logins.
# TYPE login_failures_total counter
login_failures_total{reason="password"} 4
"""
SAMPLES = {"shop": ("쇼핑몰의 /metrics", shop_metrics), "good": ("틀만 적은 것", lambda: GOOD)}


def register(app):
    @app.route("/tools/metrics", methods=["GET", "POST"])
    def metrics_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_metrics(sample[1]() if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("metrics_tool.html", looked=looked, error=error, samples=SAMPLES)
