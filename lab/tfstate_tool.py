"""테라폼 상태 파일 살펴보기: terraform.tfstate에 글자 그대로 남은 비밀 값과, 인터넷에 열려 있는 자원을 찾는다.

클라우드에 접속하지 않는다. 값은 보여 주지 않고, 넣은 파일은 저장하지 않는다.
"""

import base64
import binascii
import json
import re
from collections import Counter
from dataclasses import dataclass, field

from flask import render_template, request

from lab.code_cloud import ANYWHERE, PORTS, given_value
from lab.key_tool import letters, look_keys
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, MAX_ITEMS, MAX_LISTED, MAX_DEEP = 20_000_000, 20_000, 14, 30
# 이름만으로는 비밀인지 알기 어려운 칸
KNOWN = {
    "aws_iam_access_key": ("secret", "ses_smtp_password_v4"), "aws_ssm_parameter": ("value", "value_wo"), "aws_secretsmanager_secret_version": ("secret_string", "secret_binary"), "aws_iam_user_login_profile": ("password",),
    "random_password": ("result",), "tls_private_key": ("private_key_pem", "private_key_openssh", "private_key_pem_pkcs8"), "azurerm_key_vault_secret": ("value",), "google_secret_manager_secret_version": ("secret_data",),
    "google_service_account_key": ("private_key",), "kubernetes_secret": ("data", "binary_data"), "kubernetes_secret_v1": ("data", "binary_data"), "vault_generic_secret": ("data", "data_json"), "vault_kv_secret_v2": ("data", "data_json"),
    "azurerm_storage_account": ("primary_access_key", "secondary_access_key", "primary_connection_string", "secondary_connection_string"), "github_actions_secret": ("plaintext_value",), "cloudflare_api_token": ("value",),
}
# 비밀처럼 보이지만 아닌 이름: 이름표, 주소, 규칙, 해시
NOT_SECRET = re.compile(r"(?i)(?:_|^)(?:id|ids|arn|arns|name|names|version|versions|length|policy|type|count|enabled|rotation|rotated|days|status|expir\w*|url|uri|path|ttl|kms_key\w*|public_key\w*|fingerprint\w*|hash_key|range_key|sort_key|partition_key|wo_version|reset|required|specials?|authentication|secretsmanager\w*|protection|field|ref|format|lifetime|validity|source|keepers|encryption|method|usage|min_\w+|max_\w+|required_\w+|require_\w+|allow_\w+|tokens|options|identity|algorithm|key_name|key_pair\w*|key_spec\w*|key_usage)$")
LAUNCH = {"user_data", "user_data_base64", "user_data_raw", "custom_data", "metadata_startup_script", "startup-script", "startup_script", "user_data_replace"}
LAUNCH_SECRET = re.compile(r"(?i)(?:^|[\s;'\"])(?:export\s{1,3}|-e\s{1,3})?([a-z_]{0,40}(?:password|passwd|secret|token|api_?key|private_?key)[a-z_]{0,20})\s{0,2}[=:]\s{0,2}[\"']?([^\s\"'$<{]{6,300})")
PRIVATE = re.compile(r"-----BEGIN (?:[A-Z]{1,10} ){0,2}PRIVATE KEY")
WHERE = {
    "database": ("데이터베이스의 비밀번호", "데이터베이스에서 새 비밀번호로 바꾸고, 앱이 새 값을 읽는지 봅니다. 읽기 전용 복제본과 백업에서 되살린 것도 함께 봅니다."),
    "cloud": ("클라우드의 열쇠", "새 열쇠를 만들고 옛 열쇠를 **끈 다음** 지웁니다. 그 열쇠로 한 일을 감사 기록에서 찾습니다."),
    "private": ("비밀 열쇠(SSH, 인증서)", "새 열쇠 쌍을 만들어 바꾸고, 서버의 `authorized_keys`에서 옛 공개 열쇠를 지웁니다. 인증서의 열쇠라면 발급한 곳에 폐기를 알립니다."),
    "vault": ("비밀 보관소에 넣은 값", "보관소의 값이 가리키는 **원래 서비스에서** 새로 만들고 보관소에 다시 넣습니다. 보관소의 자물쇠는 여기 적힌 사본을 지켜 주지 않습니다."),
    "other": ("그 밖의 비밀 값", "발급한 곳에서 새로 만듭니다."),
}


@dataclass
class Resource:
    name: str
    kind: str
    read: bool  # 만든 것이 아니라 읽어 온 것(data)
    values: dict
    marked: set = field(default_factory=set)


@dataclass
class Looked:
    facts: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    kinds: list = field(default_factory=list)
    todo: list = field(default_factory=list)

    def add(self, severity, title, proof, why, fix):
        proof = list(dict.fromkeys(clean(str(p), 260) for p in proof))
        self.findings.append(Finding(severity, title, proof[:MAX_LISTED] + ([f"… 그 밖에 {len(proof) - MAX_LISTED}가지"] if len(proof) > MAX_LISTED else []), why, fix))


def rows_of(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def map_of(value):
    return value if isinstance(value, dict) else {}


def marked_in(value):
    """상태 파일이 '가릴 것'으로 적어 둔 칸의 이름."""
    found = set()
    for path in value if isinstance(value, list) else []:
        names = [step.get("value") for step in rows_of(path) if step.get("type") == "get_attr" and isinstance(step.get("value"), str)]
        if names:
            found.add(names[-1])
    return found


def read_state(data):
    """(자원들, 출력들). 지금 모양(4), 옛 모양(3), `terraform show -json`의 모양을 받는다."""
    items, outputs = [], {}
    for row in rows_of(data.get("resources")):
        for one in rows_of(row.get("instances")):
            index = one.get("index_key")
            name = ".".join(str(p) for p in (row.get("module"), "data" if row.get("mode") == "data" else None, row.get("type"), row.get("name")) if p)
            items.append(Resource(name + (f"[{index}]" if isinstance(index, (int, str)) else ""), str(row.get("type")), row.get("mode") == "data", map_of(one.get("attributes")) or map_of(one.get("attributes_flat")), marked_in(one.get("sensitive_attributes"))))
    for module in rows_of(data.get("modules")):
        outputs.update(map_of(module.get("outputs")))
        for name, row in map_of(module.get("resources")).items():
            if isinstance(row, dict):
                items.append(Resource(str(name), str(row.get("type")), str(name).startswith("data."), map_of(map_of(row.get("primary")).get("attributes"))))
    shown = map_of(data.get("values")) or map_of(data.get("planned_values"))
    todo = [map_of(shown.get("root_module"))]
    while todo and len(items) < MAX_ITEMS:
        module = todo.pop()
        todo += rows_of(module.get("child_modules"))
        for row in rows_of(module.get("resources")):
            items.append(Resource(str(row.get("address")), str(row.get("type")), row.get("mode") == "data", map_of(row.get("values")), {k for k, v in map_of(row.get("sensitive_values")).items() if v is True}))
    outputs.update(map_of(data.get("outputs")))
    outputs.update(map_of(shown.get("outputs")))
    return items[:MAX_ITEMS], {str(k): v for k, v in outputs.items() if isinstance(v, dict)}


def leaves(value, path="", deep=0):
    """겹친 값 속의 글과 수를 (경로, 마지막 이름, 값)으로."""
    if isinstance(value, dict) and deep < MAX_DEEP:
        for name, inner in value.items():
            yield from leaves(inner, f"{path}.{name}" if path else str(name), deep + 1)
    elif isinstance(value, list) and deep < MAX_DEEP:
        for no, inner in enumerate(value[:2000]):
            yield from leaves(inner, f"{path}[{no}]", deep + 1)
    elif isinstance(value, (str, int)) and not isinstance(value, bool) and value != "":
        yield path, re.split(r"[.\[]", re.sub(r"\[\d+\]$", "", path))[-1], str(value)


def secret_here(item, path, name, value):
    top = re.split(r"[.\[]", path)[0]
    if top in KNOWN.get(item.kind, ()):
        return item.kind != "aws_ssm_parameter" or item.values.get("type") in ("SecureString", None)
    if PRIVATE.search(value[:3000]):
        return True
    if NOT_SECRET.search(name) or value.lower() in ("true", "false", "null") or re.match(r"arn:|https?://[^@\s]*$|/", value):
        return False
    return given_value(name, value) or name in item.marked and bool(re.search(r"(?i)passw|secret|token|key|credential|connection_string", name)) and len(value) >= 6


def sort_of(item, name, value):
    if PRIVATE.search(value[:3000]) or item.kind == "tls_private_key":
        return "private"
    if re.search(r"secretsmanager|ssm_parameter|key_vault_secret|secret_manager|kubernetes_secret|vault_", item.kind):
        return "vault"
    if re.search(r"(?i)db_|rds|_sql|sql_|database|redis|elasticache|mongo|docdb|redshift|postgres|mysql|cosmos", item.kind + "_"):
        return "database"
    if re.search(r"iam_access_key|service_account_key|storage_account", item.kind) or re.search(r"access_key", name):
        return "cloud"
    return "other"


def opened(text):
    """서버를 켤 때 넘기는 스크립트. base64로 적힌 것도 푼다."""
    if re.fullmatch(r"[A-Za-z0-9+/\s]{40,}={0,2}\s*", text):
        try:
            return base64.b64decode(text).decode("utf-8")
        except (binascii.Error, ValueError):
            return ""
    return text


def look_tfstate(text):
    if not text.strip():
        raise ValueError("`terraform.tfstate`를 올리거나 내용을 붙여 넣으세요. `terraform show -json`의 결과도 됩니다.")
    if len(text) > MAX_TEXT:
        raise ValueError("너무 큽니다. 20MB까지 읽습니다.")
    try:
        data = json.loads(text.lstrip("\ufeff \r\n\t"))
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or not is_state(data):
        raise ValueError("테라폼 상태 파일이 아닌 것 같습니다. JSON이고 `\"terraform_version\"`이나 `\"lineage\"`가 있어야 합니다. `.tf` 코드는 코드 검사에, `terraform plan -out`으로 만든 파일은 `terraform show -json 파일`로 바꾸어 넣어 주세요.")
    out = Looked()
    if "encrypted_data" in data:
        out.facts = [("모양", "암호화한 상태 파일(OpenTofu)")]
        out.notes.append("**잘 되어 있습니다.** 파일만 가져가서는 읽을 수 없습니다. 여는 열쇠나 암호문을 같은 저장소나 같은 빌드 설정에 두지 않았는지만 확인하세요. 옮겨 오기 전의 암호화하지 않은 사본도 지웁니다.")
        return out
    items, outputs = read_state(data)
    made = [i for i in items if not i.read]
    out.facts = [("테라폼", str(data.get("terraform_version") or "적혀 있지 않음")[:40]), ("고친 횟수(serial)", str(data.get("serial", "없음"))[:20]), ("만든 자원", f"{len(made)}개"), ("읽어 온 것(data)", f"{len(items) - len(made)}개"), ("출력(output)", f"{len(outputs)}개")]
    out.kinds = Counter(clean(i.kind, 80) for i in made).most_common(40)
    look_secrets(data, items, outputs, out)
    look_open(items, out)
    look_map(items, out)
    if len(items) >= MAX_ITEMS:
        out.notes.append(f"자원이 너무 많아 처음 {MAX_ITEMS:,}개만 살펴보았습니다.")
    out.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return out


def look_secrets(data, items, outputs, out):
    found, sorts, launch, told = [], [], [], set()
    for item in items:
        for path, name, value in leaves(item.values):
            if re.split(r"[.\[]", path)[0] in LAUNCH or name in LAUNCH:
                script = opened(value)
                names = [n for n, v in LAUNCH_SECRET.findall(script[:200_000]) if given_value(n, v)]
                if not names and script.strip() and any(k.severity == HIGH for k in look_keys(script[:200_000]).keys):
                    names = ["알려진 모양의 열쇠"]
                launch += [f"{item.name}  {path} 안의 {n}" for n in names]
            elif secret_here(item, path, name, value):
                told.add(value)
                found.append(f"{item.name}  {path} = (가림)" + ("  읽어 온 것" if item.read else ""))
                sorts.append(sort_of(item, name, value))
    config = map_of(map_of(data.get("backend")).get("config"))
    held = [f"backend.config.{n} = (가림)" for n, v in config.items() if isinstance(v, str) and v and n in ("access_key", "secret_key", "password", "token", "client_secret", "sas_token", "encryption_key", "sse_customer_key", "credentials", "conn_str")]
    if held:
        out.add(HIGH, "상태를 두는 곳의 열쇠가 적혀 있음", held, "`.terraform` 폴더 안의 파일입니다. 이 열쇠면 **상태 파일 전체**를 받아 볼 수 있고, 대개 클라우드의 다른 일도 할 수 있습니다.", "열쇠를 끊고 새로 만듭니다. `backend` 덩어리에는 열쇠를 적지 말고 환경 변수나 역할로 로그인합니다. `.terraform/`을 `.gitignore`에 넣습니다.")
        sorts.append("cloud")
    if found:
        out.add(HIGH, f"비밀 값 {len(set(found))}개가 글자 그대로 남음", found, "테라폼은 만든 것의 모든 칸을 상태 파일에 적습니다. 코드에서 `sensitive = true`로 가려도 **화면에서만 가려질 뿐 여기에는 그대로** 적힙니다. 비밀 보관소에서 읽어 온(`data`) 값도 사본이 남습니다.",
                "이 파일이 나 말고 다른 사람에게 닿았다면 **모든 값을 새로 만듭니다.** 앞으로는 테라폼 1.11부터 되는 `password_wo` 같은 쓰기 전용 칸이나 `ephemeral`을 씁니다. 데이터베이스는 `manage_master_user_password = true`로 비밀번호를 클라우드가 만들고 바꾸게 할 수도 있습니다.")
    if launch:
        out.add(HIGH, "서버를 켤 때 넘기는 스크립트에 비밀 값이 있음", launch, "이 스크립트는 상태 파일뿐 아니라 **그 서버 안의 누구나** `169.254.169.254`에서 읽을 수 있고, 클라우드 콘솔에서 서버를 볼 권한만 있어도 보입니다.", "스크립트에는 값 대신 **어디서 읽을지만** 적습니다. 서버에 역할을 주고, 켜질 때 비밀 보관소에서 읽게 합니다.")
        sorts.append("other")
    long = [t for t in told if len(t) >= 8]
    plain = [f"output.{n} = (가림)" for n, o in outputs.items() if o.get("sensitive") is not True and any(any(t in v for t in long) or PRIVATE.search(v[:3000]) or (given_value(last or n, v) or given_value(n, v)) and not NOT_SECRET.search(last or n) and not NOT_SECRET.search(n) and not re.match(r"arn:|https?://[^@\s]*$|/", v) for _p, last, v in leaves(o.get("value")))]
    if plain:
        out.add(MIDDLE, "비밀 값을 가리지 않고 출력함", plain, "`terraform apply`를 할 때마다 화면과 **빌드 기록에** 그대로 찍힙니다. 빌드 기록은 상태 파일보다 보는 사람이 많습니다.", "정말 필요한 출력인지 먼저 봅니다. 필요하면 `sensitive = true`를 붙이고, 지난 빌드 기록에 찍힌 값은 새로 만듭니다.")
    out.todo = [WHERE[s] for s in WHERE if s in sorts]


def ports_open(item):
    """인터넷 전체에 연 관리용 포트의 이름."""
    v, rules = item.values, []
    if item.kind in ("aws_security_group", "aws_default_security_group"):
        rules = rows_of(v.get("ingress"))
    elif item.kind == "aws_security_group_rule" and v.get("type") == "ingress" or item.kind == "aws_vpc_security_group_ingress_rule":
        rules = [v]
    for rule in rules:
        reach = [x for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6") for x in (rule.get(k) if isinstance(rule.get(k), list) else [rule.get(k)])]
        if not any(isinstance(x, str) and x in ANYWHERE for x in reach):
            continue
        low, high = rule.get("from_port"), rule.get("to_port")
        if str(rule.get("protocol", rule.get("ip_protocol"))) in ("-1", "all"):
            yield "모든 포트"
        elif isinstance(low, int) and isinstance(high, int) and str(rule.get("protocol", rule.get("ip_protocol"))) not in ("icmp", "icmpv6"):
            yield from (f"{PORTS[p]}({p})" for p in PORTS if low <= p <= high) if high - low <= 1000 else ["거의 모든 포트"]


def look_open(items, out):
    ports, bases, stores = [], [], []
    for item in items:
        if item.read:
            continue
        v = item.values
        ports += [f"{item.name}  {what}" for what in ports_open(item)]
        if v.get("publicly_accessible") in (True, "true") and re.search(r"db_|rds|redshift|docdb|dms", item.kind):
            bases.append(item.name + (f"  {v['endpoint']}" if isinstance(v.get("endpoint"), str) else ""))
        if v.get("acl") in ("public-read", "public-read-write") and "s3" in item.kind:
            stores.append(f"{item.name}  acl = {v['acl']}")
    if ports:
        out.add(HIGH, "관리용 포트가 인터넷 전체에 열려 있음", ports, "상태 파일은 코드가 아니라 **마지막으로 적용한 실제 모습**입니다. 비밀번호까지 함께 새면 바로 들어올 수 있는 조합이 됩니다.", "내 주소나 앱 서버의 보안 그룹에서만 열어 둡니다. 콘솔에서 고치면 다음 `apply`가 되돌리므로 코드를 고칩니다.")
    if bases:
        out.add(MIDDLE, "데이터베이스에 바깥 주소가 있음", bases, "인터넷에서 이름을 찾을 수 있는 데이터베이스입니다. 보안 그룹까지 열려 있으면 비밀번호만으로 접속됩니다.", "`publicly_accessible = false`로 바꾸고, 앱 서버를 거쳐 접속합니다.")
    if stores:
        out.add(MIDDLE, "저장소를 모두에게 공개함", stores, "공개하는 웹 파일용이라면 괜찮습니다. 백업이나 올린 파일이 섞이면 누구나 받습니다.", "공개할 파일만 담은 저장소인지 봅니다. 아니라면 공개 막기 네 가지를 모두 켭니다.")


def look_map(items, out):
    """비밀은 아니지만 바깥 사람이 모르던 것."""
    accounts, addresses, ends = set(), set(), set()
    for item in items:
        for name in ("arn", "id", "account_id", "owner_id"):
            value = item.values.get(name)
            if isinstance(value, str) and (m := re.match(r"arn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):", value) or re.fullmatch(r"(\d{12})", value)):
                accounts.add(m[1])
        for name, value in item.values.items():
            if isinstance(value, str) and value and re.fullmatch(r"public_ip|nat_ip|ip_address|ipv4_address", name) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value) and not re.match(r"10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|127\.", value):
                addresses.add(value)
            elif isinstance(value, str) and re.fullmatch(r"endpoint|address|primary_endpoint_address", name) and re.search(r"\.(?:rds|cache|redshift|docdb)\.[\w.-]*amazonaws\.com|\.database\.(?:windows|azure)\.", value):
                ends.add(value)
    proof = [f"{title}: {', '.join(sorted(values)[:8])}" + (f" 외 {len(values) - 8}개" if len(values) > 8 else "") for title, values in (("클라우드 계정 번호", accounts), ("바깥 주소", addresses), ("데이터베이스의 이름", ends)) if values]
    if proof:
        out.add(LOW, "우리 시스템의 지도가 됨", proof, "비밀 값은 아니지만, 한 파일로 무엇이 어디에 있는지 모두 알 수 있습니다. 보안 그룹의 번호와 역할의 이름까지 있어 다음 공격을 준비하기 쉬워집니다.", "새어 나갔다면 이 이름들로 온 접속이 있는지 기록을 봅니다. 주소를 모두 바꿀 필요는 없습니다.")


def is_state(data):
    return "encrypted_data" in data and "encryption_version" in data or isinstance(data.get("version"), int) and ("lineage" in data or "terraform_version" in data or "backend" in data and "serial" in data) or "format_version" in data and ("terraform_version" in data or "planned_values" in data) and ("values" in data or "planned_values" in data)


def is_tfstate(text):
    """테라폼 상태 파일이거나 `terraform show -json`의 결과인가."""
    if not isinstance(text, str) or not text.lstrip("\ufeff \r\n\t").startswith("{") or len(text) > MAX_TEXT:
        return False
    if not any(f'"{word}"' in text for word in ("terraform_version", "lineage", "encrypted_data")):
        return False
    try:
        data = json.loads(text.lstrip("\ufeff \r\n\t"))
    except (ValueError, RecursionError):
        return False
    return isinstance(data, dict) and is_state(data)


def made_state(resources, outputs=None, **more):
    """테라폼 1.x가 적는 모양의 상태 파일. resources는 (mode, type, name, 칸들, 가릴 칸들)."""
    rows = [{"mode": mode, "type": kind, "name": name, "provider": f'provider["registry.terraform.io/hashicorp/{kind.partition("_")[0]}"]',
             "instances": [{"schema_version": 0, "attributes": values, "sensitive_attributes": [[{"type": "get_attr", "value": m}] for m in marked]}]} for mode, kind, name, values, marked in resources]
    return json.dumps({"version": 4, "terraform_version": "1.13.4", "serial": 47, "lineage": "0c1f6b1e-0000-4000-8000-5a3c2d1e9f00", "outputs": outputs or {}, "resources": rows, **more}, indent=2, ensure_ascii=False)


def shop_state():
    word, key = letters(20, 137), letters(40, 138)
    script = f"#!/bin/bash\nexport DB_PASSWORD={word}\n/opt/shop/start.sh\n"
    return made_state([
        ("managed", "random_password", "db", {"length": 20, "result": word}, ["result"]),
        ("managed", "aws_db_instance", "main", {"identifier": "shop-db", "endpoint": "shop-db.c9ex.ap-northeast-2.rds.amazonaws.com:3306", "username": "admin", "password": word, "publicly_accessible": True, "arn": "arn:aws:rds:ap-northeast-2:123456789012:db:shop-db"}, ["password"]),
        ("managed", "aws_iam_access_key", "deploy", {"user": "deploy", "secret": key}, ["secret"]),
        ("managed", "aws_instance", "web", {"public_ip": "203.0.113.20", "user_data_base64": base64.b64encode(script.encode()).decode()}, []),
        ("managed", "aws_security_group", "db", {"ingress": [{"from_port": 3306, "to_port": 3306, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}, []),
        ("data", "aws_secretsmanager_secret_version", "pay", {"secret_id": "shop/pay", "secret_string": letters(32, 139)}, ["secret_string"]),
    ], {"db_url": {"value": f"mysql://admin:{word}@shop-db.c9ex.ap-northeast-2.rds.amazonaws.com/shop", "type": "string"}, "site": {"value": "https://shop.example", "type": "string"}})


SAMPLES = {
    "shop": ("쇼핑몰의 상태 파일", shop_state),
    "good": ("비밀 값을 남기지 않은 것", lambda: made_state([
        ("managed", "aws_db_instance", "main", {"identifier": "shop-db", "username": "admin", "password": None, "password_wo": None, "password_wo_version": 3, "manage_master_user_password": None, "publicly_accessible": False}, ["password"]),
        ("managed", "aws_s3_bucket", "files", {"bucket": "shop-files", "acl": None}, [])], {"db_password": {"value": "", "type": "string", "sensitive": True}})),
    "sealed": ("암호화한 OpenTofu 상태", lambda: json.dumps({"serial": 12, "lineage": "0c1f6b1e-0000-4000-8000-5a3c2d1e9f00", "meta": {"key_provider.aws_kms.main": "…"}, "encrypted_data": "q83vEjRWeJCrze8=", "encryption_version": "v0"}, ensure_ascii=False)),
}


def register(app):
    @app.route("/tools/tfstate", methods=["GET", "POST"])
    def tfstate_tool():
        looked, error = None, None
        if request.method == "POST":
            sample = SAMPLES.get(request.form.get("sample", ""))
            try:
                looked = look_tfstate(sample[1]() if sample else sent_text())
            except ValueError as exc:
                error = str(exc)
        return render_template("tfstate_tool.html", looked=looked, error=error, samples=SAMPLES)
