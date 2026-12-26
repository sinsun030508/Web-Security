"""라이브러리 목록 검사: requirements.txt, package.json, .npmrc, go.mod, composer.json, Gemfile과 자바 목록에서 위험한 줄을 찾는다. 설치하거나 인터넷에 묻지 않고 글자로만 읽는다.

알려진 취약점 표는 실습과 이어지는 유명한 것만 담았다. 전체는 pip-audit, npm audit, govulncheck, composer audit가 본다.
버전은 2026-12-26에 PyPI와 npm이 공개한 권고, OSV가 모은 GitHub 권고에서 확인했다.
"""

import json
import re
from pathlib import Path

from lab import code_deps_java as java
from lab import code_deps_ruby as ruby
from lab.code_base import PLACEHOLDER, Problems, cover
from lab.code_conf import Out
from lab.code_deploy import add_shell
from lab.code_deps_java import number

REQUIREMENT = re.compile(r"\s*([A-Za-z0-9][\w.-]{0,100})\s*(?:\[[^\]\n]{0,200}\])?\s*((?:(?:===?|~=|!=|[<>]=?)\s*[\w.*+!-]{1,60}(?:\s*,)?\s*)*)(?:;.*)?")
OPTION = re.compile(r"\s*(-r|-c|-e|-i|-f|--[a-z-]+)(?:[=\s]+(\S+))?")
SECTION = re.compile(r'"(?:dependencies|devDependencies|optionalDependencies|peerDependencies|scripts|require|require-dev)"\s*:\s*\{')
MODULE = re.compile(r"^module[ \t]+\S+[ \t]*(?://.*)?$", re.M)
GO_ROW = re.compile(r"\s*(?:require\s+)?([\w.~-]+(?:/[\w.~-]+)*)\s+v(\d[\w.+-]{0,100})\s*(?://.*)?")
GO_REPLACE = re.compile(r"\s*(?:replace\s+)?(\S{1,300})(?:\s+v\S{1,100})?\s+=>\s+(\S{1,300})(?:\s+v(\S{1,100}))?\s*(?://.*)?")
COMPOSER = re.compile(r'"(?:require|require-dev)"\s*:\s*\{')
NPMRC = re.compile(r"^[ \t]*(?:(?:@[\w.-]+:)?registry|strict-ssl|//[^\s=]+:_\w+|_auth\w*)\s*=", re.M | re.I)
TOKEN = re.compile(r'\\.|"((?:[^"\\\n]|\\.)*)"(\s*:)?|[{}\[\]]|\b(?:true|false)\b')
LOCAL = re.compile(r"http://(?:localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)", re.I)
COMMIT = re.compile(r"[@#][0-9a-f]{40}\b")
GIT = re.compile(r"(?:git\+|git:|github:|gitlab:|bitbucket:|ssh:)|\.git(?:[#@]|$)|^[\w.-]+/[\w.-]+(?:#.*)?$")

# 이름: [(이 버전부터, 이 버전에서 고침, 심각도, 무슨 일이 생기는지, 번호, 심화 편)]
KNOWN = {
    "pip": {
        "pyyaml": [("0", "5.4", "높음", "`yaml.load`로 읽은 글이 서버에서 코드로 실행될 수 있습니다.", "CVE-2020-14343", "deserialize")],
        "jinja2": [("0", "3.1.6", "중간", "샌드박스로 막은 템플릿에서도 빠져나와 코드를 실행할 수 있습니다.", "CVE-2025-27516", "ssti")],
        "flask": [("0", "2.2.5", "중간", "다른 사람의 로그인 쿠키가 캐시 서버를 거쳐 전달될 수 있습니다.", "CVE-2023-30861", "cachetrick"),
                  ("2.3", "2.3.2", "중간", "다른 사람의 로그인 쿠키가 캐시 서버를 거쳐 전달될 수 있습니다.", "CVE-2023-30861", "cachetrick")],
        "django": [(low, fixed, "높음", "바깥에서 받은 이름을 `filter()`에 풀어 넣으면 SQL 인젝션이 됩니다.", "CVE-2025-64459", "sqli")
                   for low, fixed in (("0", "4.2.26"), ("5.0", "5.1.14"), ("5.2", "5.2.8"))],
        "werkzeug": [("0", "3.0.3", "중간", "디버그 화면을 켠 개발자의 컴퓨터에서 코드가 실행될 수 있습니다.", "CVE-2024-34069", "errors")],
        "python-jose": [("0", "3.5.1", "높음", "공개 키로 서명을 위조한 토큰을 받아들일 수 있습니다.", "CVE-2026-85394", "jwt")],
        "pyjwt": [("1.5", "2.4.0", "높음", "허용할 서명 방식을 정하지 않으면 공개 키로 위조한 토큰을 받아들일 수 있습니다.", "CVE-2022-29217", "jwt")],
        "pillow": [("0", "10.0.1", "높음", "조작한 WebP 그림을 열면 메모리가 깨져 코드 실행까지 이어질 수 있습니다.", "CVE-2023-4863", "upload")],
        "gunicorn": [("0", "22.0.0", "높음", "앞의 프록시와 요청의 끝을 다르게 읽어 요청을 몰래 끼워 넣을 수 있습니다.", "CVE-2024-1135", "smuggle")],
        "aiohttp": [("1.0.5", "3.9.2", "높음", "`follow_symlinks`를 켠 정적 폴더에서 폴더 밖의 파일을 읽을 수 있습니다.", "CVE-2024-23334", "traversal")],
        "python-multipart": [("0", "0.0.7", "높음", "머리글 하나로 정규식을 오래 돌게 해 서버를 멈출 수 있습니다.", "CVE-2024-24762", "redos")],
    },
    "npm": {
        "lodash": [("0", "4.17.21", "높음", "`_.template`에 넘긴 값으로 코드가 실행될 수 있습니다.", "CVE-2021-23337", "ssti")],
        "minimist": [("1.0.0", "1.2.6", "중간", "명령 인자로 모든 객체의 값을 바꿀 수 있습니다(프로토타입 오염).", "CVE-2021-44906", "proto")],
        "jsonwebtoken": [("0", "9.0.0", "높음", "토큰 서명에 맞지 않는 종류의 키를 받아들입니다.", "CVE-2022-23539", "jwt")],
        "axios": [("0", "0.30.0", "높음", "입력값이 온전한 주소이면 정해 둔 서버 대신 그 주소로 접속합니다.", "CVE-2025-27152", "ssrf"),
                  ("1.0.0", "1.8.2", "높음", "입력값이 온전한 주소이면 정해 둔 서버 대신 그 주소로 접속합니다.", "CVE-2025-27152", "ssrf")],
        "ejs": [("0", "3.1.7", "높음", "요청의 값을 그대로 넘기면 템플릿 설정이 바뀌어 코드가 실행됩니다.", "CVE-2022-29078", "ssti")],
        "handlebars": [("0", "4.7.7", "높음", "공격자가 쓴 템플릿을 컴파일하면 서버에서 코드가 실행됩니다.", "CVE-2021-23369", "ssti")],
        "mongoose": [(low, fixed, "높음", "`populate`의 조건에 검색 명령을 끼워 넣을 수 있습니다.", "CVE-2025-23061", "nosql")
                     for low, fixed in (("0", "6.13.6"), ("7.0.0", "7.8.4"), ("8.0.0", "8.9.5"))],
        "next": [(low, fixed, "높음", "머리글 하나로 미들웨어의 로그인 확인을 건너뛸 수 있습니다.", "CVE-2025-29927", "access")
                 for low, fixed in (("12.0.0", "12.3.5"), ("13.0.0", "13.5.9"), ("14.0.0", "14.2.25"), ("15.0.0", "15.2.3"))],
        "mysql2": [("0", "3.9.4", "높음", "조작한 값으로 서버에서 코드가 실행될 수 있습니다.", "CVE-2024-21508", "sqli")],
        "sequelize": [("0", "6.19.1", "높음", "`replacements`를 `where`와 함께 쓰면 SQL 인젝션이 됩니다.", "CVE-2023-25813", "sqli")],
        "express-fileupload": [("0", "1.1.9", "높음", "올리는 파일의 이름으로 모든 객체의 값을 바꿀 수 있습니다.", "CVE-2020-7699", "proto")],
        "jquery": [("1.0.3", "3.5.0", "중간", "걸러 낸 HTML도 `.html()`에 넣으면 스크립트로 바뀔 수 있습니다.", "CVE-2020-11023", "xss")],
    },
    "go": {
        "github.com/dgrijalva/jwt-go": [("0", "4", "높음", "토큰을 받을 곳(`aud`)의 확인을 건너뛸 수 있습니다.", "CVE-2020-26160", "jwt")],
        "github.com/gin-gonic/gin": [("0", "1.7.7", "높음", "`X-Forwarded-For` 머리글로 접속 주소를 속일 수 있습니다.", "CVE-2020-28483", "xff")],
        "github.com/gin-contrib/cors": [("0", "1.6.0", "높음", "별표를 넣은 주소가 비슷한 이름의 다른 사이트까지 허락합니다.", "CVE-2019-25211", "cors")],
        "github.com/labstack/echo/v4": [("0", "4.15.3", "높음", "주소의 `/`를 `%2F`로 적으면 로그인 확인을 건너뛰고 정적 파일을 읽을 수 있습니다.", "CVE-2026-55677", "pathbypass")],
        "github.com/gofiber/fiber/v2": [("0", "2.52.5", "높음", "공격자가 정한 번호로 세션이 만들어집니다(세션 고정).", "CVE-2024-38513", "fixation")],
        "github.com/go-chi/chi/v5": [("0", "5.3.0", "중간", "`RealIP` 미들웨어를 쓰면 머리글로 접속 주소를 속일 수 있습니다.", "CVE-2026-72816", "xff")],
        "github.com/jackc/pgx/v4": [("0", "4.18.2", "높음", "4GB가 넘는 값을 보내면 SQL 인젝션이 됩니다.", "CVE-2024-27304", "sqli")],
        "github.com/jackc/pgx/v5": [("5.0.0", "5.5.4", "높음", "4GB가 넘는 값을 보내면 SQL 인젝션이 됩니다.", "CVE-2024-27304", "sqli")],
        "github.com/mholt/archiver/v3": [("0", "3.5.2", "높음", "조작한 ZIP을 풀면 폴더 밖의 파일을 덮어쓸 수 있습니다.", "CVE-2025-3445", "zipslip")],
        "github.com/go-git/go-git/v5": [("0", "5.13.0", "높음", "저장소 주소에 `git` 명령의 옵션을 끼워 넣을 수 있습니다.", "CVE-2025-21613", "cmdi")],
        "google.golang.org/grpc": [("0", "1.79.3", "중간", "맨 앞의 `/`를 뺀 경로로 막아 둔 기능을 부를 수 있습니다. 경로로 권한을 확인하는 gRPC 서버만 해당합니다.", "CVE-2026-33186", "pathbypass")],
    },
    "composer": {
        "laravel/framework": [(low, fixed, "높음", "글자가 아닌 값을 보내 API 토큰 확인을 지나칠 수 있습니다. `token` 방식의 인증을 쓸 때만 해당합니다.", "CVE-2026-114509", "access")
                   for low, fixed in (("0", "10.50.4"), ("11.0.0", "11.56.1"), ("12.0.0", "12.68.0"), ("13.0.0", "13.27.0"))],
        "facade/ignition": [(low, fixed, "높음", "디버그 모드를 켠 사이트에서 로그인 없이 코드가 실행됩니다.", "CVE-2021-3129", "errors")
                   for low, fixed in (("0", "1.6.15"), ("1.7.0", "1.16.14"), ("2.0.0", "2.4.2"), ("2.5.0", "2.5.2"))],
        "phpunit/phpunit": [(low, fixed, "높음", "`vendor` 폴더가 웹에서 열리면 요청으로 보낸 PHP 코드가 실행됩니다.", "CVE-2017-9841", "cmdi")
                   for low, fixed in (("4.8.19", "4.8.28"), ("5.0.10", "5.6.3"))],
        "phpmailer/phpmailer": [("5.0.0", "5.2.20", "높음", "보내는 사람의 주소에 옵션을 끼워 넣어 서버에서 코드를 실행할 수 있습니다.", "CVE-2016-10045", "cmdi")],
        "guzzlehttp/guzzle": [(low, fixed, "중간", "다른 사이트로 이동할 때 로그인 정보를 함께 보낼 수 있습니다.", "CVE-2022-31090", "refleak")
                   for low, fixed in (("0", "6.5.8"), ("7.0.0", "7.4.5"))],
        "twig/twig": [("1.15.1", "3.26.0", "높음", "공격자가 템플릿을 쓸 수 있으면 서버에서 코드가 실행됩니다.", "CVE-2026-46633", "ssti")],
        "smarty/smarty": [(low, fixed, "높음", "공격자가 템플릿을 쓸 수 있으면 서버에서 코드가 실행됩니다.", "CVE-2024-35226", "ssti")
                   for low, fixed in (("3.0.0", "4.5.3"), ("5.0.0", "5.1.1"))],
        "symfony/http-foundation": [(low, fixed, "높음", "`/`로 시작하지 않게 읽히는 주소로 접근 제한을 지나칠 수 있습니다.", "CVE-2025-64500", "pathbypass")
                   for low, fixed in (("0", "5.4.50"), ("6.0.0", "6.4.29"), ("7.0.0", "7.3.7"))],
        "firebase/php-jwt": [("0", "6.0.0", "높음", "공개 키로 서명을 위조한 토큰을 받아들일 수 있습니다.", "CVE-2021-46743", "jwt")],
        "dompdf/dompdf": [("0", "2.0.2", "높음", "조작한 SVG로 서버의 객체를 되살려 코드 실행까지 이어질 수 있습니다.", "CVE-2023-23924", "deserialize")],
        "livewire/livewire": [("3.0.0", "3.6.4", "높음", "로그인 없이 요청 하나로 서버에서 명령이 실행될 수 있습니다.", "CVE-2025-54068", "deserialize")],
        "codeigniter4/framework": [("0", "4.7.4", "높음", "올린 파일의 이름으로 정해진 폴더 밖에 파일을 쓸 수 있습니다.", "CVE-2026-63222", "upload")],
    },
}
KNOWN["maven"] = KNOWN["gradle"] = java.KNOWN
KNOWN["gem"] = ruby.KNOWN
# 고친 버전이 아직 없어 다른 것으로 바꿔야 하는 패키지
REPLACE = {"python-jose": "PyJWT", "github.com/dgrijalva/jwt-go": "github.com/golang-jwt/jwt/v5", "github.com/mholt/archiver/v3": "github.com/mholt/archives", "log4j:log4j": "ch.qos.reload4j:reload4j"}
AUDIT = {"pip": "pip-audit", "npm": "npm audit", "go": "govulncheck ./...", "composer": "composer audit", "maven": "mvn org.owasp:dependency-check-maven:check", "gradle": "gradle dependencyCheckAnalyze", "gem": "bundle-audit check --update"}
SHOW = {"pip": "pip show {}", "npm": "npm ls {}", "go": "go list -m {}", "composer": "composer show {}", "maven": "mvn dependency:tree -Dincludes={}", "gradle": "gradle dependencies", "gem": "bundle info {}"}
PIN = {"pip": "{}==<최신 버전>  # {} 이상", "npm": '"{}": "^{}"', "go": "go get {}@latest  # v{} 이상", "composer": '"{}": "^{}"', "maven": "<!-- {} -->\n<version>{}</version>", "gradle": 'implementation("{}:{}")', "gem": 'gem "{}", "~> {}"'}
LOCK = {"pip": "{}==<확인한 버전>\n# 지금 설치된 버전 그대로 적기\npip freeze > requirements.txt", "npm": '"{}": "^<확인한 버전>"\n// 서버에서는 잠금 파일 그대로 설치: npm ci',
        "composer": '"{}": "^<확인한 버전>"\n// 서버에서는 잠금 파일 그대로 설치: composer install', "maven": "<!-- {} -->\n<version>확인한 버전</version>", "gradle": 'implementation("{}:<확인한 버전>")',
        "gem": 'gem "{}", "~> <확인한 버전>"\n# Gemfile.lock도 저장소에 올리고, 서버에서는 그대로 설치: bundle config set deployment true'}
# 계정을 빼앗기거나 만든 사람이 악성 코드를 넣어 올린 적이 있는 버전
STOLEN = {
    "event-stream": {"3.3.6"}, "flatmap-stream": {"0.1.1"}, "ua-parser-js": {"0.7.29", "0.8.0", "1.0.0"}, "node-ipc": {"10.1.1", "10.1.2"},
    "coa": {"2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"}, "rc": {"1.2.9", "1.3.9", "2.3.9"}, "chalk": {"5.6.1"}, "debug": {"4.4.2"},
    "axios": {"1.14.1", "0.30.4"}, "eslint-config-prettier": {"8.10.1", "9.1.1", "10.1.6", "10.1.7"}, "@solana/web3.js": {"1.95.6", "1.95.7"},
    "github.com/boltdb-go/bolt": {"*"}, "intercom/intercom-php": {"5.0.2"},  # *는 이름부터 가짜인 것
    **ruby.STOLEN,
}
for _kind, _prefix in (("npm", ""), ("pip", "pip:")):  # 파이썬 이름은 npm과 겹치지 않게 앞에 표시를 붙인다
    for _name, _versions in json.loads((Path(__file__).parent / "stolen_versions.json").read_text(encoding="utf-8"))[_kind].items():
        STOLEN[_prefix + _name] = STOLEN.get(_prefix + _name, set()) | set(_versions)
# 만든 사람이 관리를 그만두고 대신 쓸 것을 알려 준 패키지
LEFT = {"swiftmailer/swiftmailer": "symfony/mailer", "fzaninotto/faker": "fakerphp/faker"}
POPULAR = {
    "pip": """requests flask django numpy pandas scipy matplotlib urllib3 cryptography setuptools sqlalchemy pillow pyyaml jinja2 werkzeug beautifulsoup4 selenium
        tensorflow scikit-learn opencv-python fastapi uvicorn gunicorn celery pytest psycopg2 pymysql paramiko python-dateutil python-dotenv certifi colorama
        aiohttp pydantic boto3 discord.py openai transformers""".split(),
    "npm": """express lodash react react-dom axios chalk commander moment webpack typescript eslint prettier jquery mongoose dotenv nodemon jsonwebtoken bcrypt
        cross-env body-parser cookie-parser socket.io multer sequelize passport puppeteer electron tailwindcss next-auth node-fetch uuid""".split(),
    "go": """github.com/gin-gonic/gin github.com/gorilla/mux github.com/sirupsen/logrus github.com/stretchr/testify github.com/spf13/cobra github.com/spf13/viper github.com/labstack/echo
        github.com/gofiber/fiber github.com/go-chi/chi github.com/golang-jwt/jwt github.com/go-sql-driver/mysql github.com/lib/pq github.com/jackc/pgx github.com/redis/go-redis
        github.com/google/uuid github.com/boltdb/bolt github.com/gorilla/websocket github.com/prometheus/client_golang github.com/aws/aws-sdk-go-v2""".split(),
    "composer": """laravel/framework symfony/console symfony/http-foundation guzzlehttp/guzzle monolog/monolog phpunit/phpunit twig/twig phpmailer/phpmailer doctrine/orm
        nesbot/carbon vlucas/phpdotenv firebase/php-jwt league/flysystem ramsey/uuid predis/predis livewire/livewire""".split(),
    "maven": java.POPULAR, "gradle": java.POPULAR, "gem": ruby.POPULAR,
}
SIMILAR_BUT_REAL = {"com.squareup.okhttp:okhttp", "preact", "color", "request", "colorama", "bcryptjs", "psycopg", "opencv-python", "pymssql", "boto", "electrons", "multer", "tensorflow", "pytest"}
OTHER_NAME = {"sklearn": "scikit-learn", "cv2": "opencv-python", "pil": "pillow", "yaml": "pyyaml", "dotenv": "python-dotenv", "jwt": "pyjwt",
              "beautifulsoup": "beautifulsoup4", "crypto": "pycryptodome", "dateutil": "python-dateutil", "discord": "discord.py"}


def one_apart(a: str, b: str) -> bool:
    """한 글자를 빼거나 넣거나 바꾸거나, 이웃한 두 글자를 바꾸면 같아지는지."""
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    start = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    x, y = a[start:], b[start:]
    return x[1:] == y[1:] or x[1:] == y or x == y[1:] or len(x) > 1 and len(y) > 1 and x[:2] == y[1::-1] and x[2:] == y[2:]


class Deps:
    def __init__(self, out, kind):
        self.out, self.kind, self.loose = out, kind, []

    def key(self, name):
        return name.lower().replace("_", "-") if self.kind in ("pip", "npm") else name.lower()

    def pin(self, name, version):
        if self.kind == "gradle" and name == f"{java.BOOT}:spring-boot-dependencies":
            return f'id("{java.BOOT}") version "{version}"'
        return PIN[self.kind].format(name, version)

    def name(self, name, line):
        key = self.key(name)
        if self.kind == "go":
            key = re.sub(r"/v\d+$", "", key)
        real = OTHER_NAME.get(key) if self.kind == "pip" else None
        if not real and key not in POPULAR[self.kind] and key not in SIMILAR_BUT_REAL:
            real = next((p for p in POPULAR[self.kind] if len(p) >= 5 and one_apart(key, p)), None)
        if real:
            self.out.add("중간", f"이름이 비슷한 다른 패키지일 수 있음: {name}", line, f"많이 쓰는 것은 `{real}`입니다. 비슷한 이름으로 악성 패키지를 올려 두고 잘못 적기를 기다리는 공격이 있습니다.",
                         "공식 문서에서 설치할 이름을 확인하고 고칩니다.", real if self.kind not in ("npm", "composer") else f'"{real}": "..."', "")

    def version(self, name, spec, line, low, ceiling, same=None):
        """low: 설치될 수 있는 가장 낮은 버전, ceiling: 이 버전부터는 설치되지 않음(정확히 고정했으면 None), same: 표에서 대신 찾을 이름"""
        key = same or self.key(name)
        stolen = STOLEN.get(f"pip:{key}" if self.kind == "pip" else key, ())
        if "*" in stolen or ceiling is None and spec.lstrip("=v ") in stolen:
            self.out.add("높음", f"악성 코드가 들어 있던 버전: {name} {spec}", line, "이 버전은 공격자가 악성 코드를 넣어 올린 적이 있어 저장소에서 내려졌습니다.",
                         "다른 버전으로 바꾸고, 설치한 적이 있다면 그 컴퓨터에 있던 비밀번호와 토큰을 모두 새로 발급받습니다.", "go get github.com/boltdb/bolt" if "*" in stolen else ("{}==<다른 버전>" if self.kind == "pip" else "npm install {}@latest" if self.kind == "npm" else "composer require {}").format(name), "")
            return
        for start, fixed, severity, what, number_, deep in KNOWN[self.kind].get(key, ()):
            if not number(start) <= low < number(fixed):
                continue
            reach = ceiling is not None and number(fixed) < ceiling
            check = SHOW[self.kind].format(name)
            self.out.add("낮음" if reach else severity, f"알려진 취약점이 있는 버전: {name} {spec}", line,
                         f"{what} ({number_})" + (f" 적어 둔 범위에는 고친 버전도 들어 있으니, 실제로 설치된 버전을 `{check}`로 확인하세요." if reach else ""),
                         f"확인한 날까지 고친 버전이 나오지 않았으니 `{REPLACE[key]}`로 바꿉니다." if key in REPLACE else
                         f"적어도 {fixed} 이상으로 올립니다. 그 뒤에 나온 취약점도 있을 수 있으니 최신 버전이 좋고, `{AUDIT[self.kind]}`로 전체를 확인합니다.",
                         {"go": "go get {}", "pip": "{}==<최신 버전>"}.get(self.kind, LOCK[self.kind] if self.kind in LOCK else "{}").format(REPLACE[key]) if key in REPLACE else self.pin(name, fixed), deep)

    def link(self, url, line):
        if re.search(r"(?:^|\+)(?:http|git)://", url) and not LOCAL.search(url):
            self.out.add("높음", "암호화하지 않은 주소에서 설치함", line, "같은 네트워크의 공격자가 중간에서 악성 패키지로 바꿔 보낼 수 있고, 설치하는 순간 실행됩니다.", "`https://` 주소를 씁니다.",
                         cover(re.sub(r"\b(?:http|git)://", "https://", url[:300])), "")
        elif GIT.search(url) and not COMMIT.search(url):
            self.out.add("중간", "바뀔 수 있는 Git 주소에서 설치함", line, "브랜치나 태그는 나중에 다른 코드를 가리킬 수 있습니다. 그 저장소가 뚫리면 다음 설치 때 악성 코드가 들어옵니다.",
                         "확인한 커밋의 전체 값 40글자를 적습니다.",
                         "git+https://github.com/OWNER/REPO@<커밋 40글자>" if self.kind == "pip" else 'gem "REPO", github: "OWNER/REPO", ref: "<커밋 40글자>"' if self.kind == "gem" else '"REPO": "github:OWNER/REPO#<커밋 40글자>"', "")

    def finish(self):
        if self.loose:
            name, line = self.loose[0]
            more = f" 외 {len(self.loose) - 1}개" if len(self.loose) > 1 else ""
            self.out.add("낮음", f"버전을 정하지 않음: {name}{more}", line, "설치할 때마다 그때의 최신 버전이 들어옵니다. 패키지가 하루만 뚫려도 그날 설치한 컴퓨터가 감염되고, 갑자기 동작이 달라지기도 합니다.",
                         "확인한 버전을 적고, 올릴 때는 바뀐 점을 보고 올립니다.", LOCK[self.kind].format(name), "")


def check_requirements(text, out):
    deps, rows, at = Deps(out, "pip"), text.split("\n"), 0
    while at < len(rows):
        line, parts = at + 1, []
        while True:
            row = re.sub(r"(?:^|\s)#.*", "", rows[at][:2000])
            at += 1
            parts.append(row.rstrip("\\ "))
            if not row.endswith("\\") or at >= len(rows):
                break
        row = " ".join(parts[:200]).strip()
        if m := OPTION.match(row):
            option, value = m[1], m[2] or ""
            if option == "--trusted-host":
                out.add("높음", "HTTPS 인증서를 확인하지 않고 설치함", line, "중간에서 악성 패키지로 바꿔 보내도 알 수 없습니다.", "이 줄을 지우고, 사설 저장소라면 그 인증서를 등록합니다.", "--cert company-ca.pem", "")
            elif option == "--extra-index-url":
                out.add("중간", "두 저장소에서 함께 찾음", line, "pip는 양쪽을 모두 보고 버전이 더 높은 것을 고릅니다. 사내 패키지와 같은 이름을 공개 저장소에 높은 버전으로 올리면 그것이 설치됩니다(의존성 혼동).",
                        "공개 패키지까지 대신 받아 주는 사설 저장소 하나만 씁니다.", "--index-url https://pypi.company.example/simple", "")
            if option in ("-e", "--editable", "-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
                deps.link(value, line)
            continue
        name, _, url = row.partition("@")
        if "://" in row:
            deps.link(url.strip() if url and "://" not in name else row, line)
            continue
        m = REQUIREMENT.fullmatch(re.sub(r"\s--hash=\S+", "", row))
        if not m:
            continue
        name, spec = m[1], re.sub(r"\s", "", m[2]).strip(",")
        deps.name(name, line)
        rules = re.findall(r"(===?|~=|!=|[<>]=?)([^,]+)", spec)
        if not any(op in ("==", "===", "~=", "<", "<=") for op, _v in rules):
            deps.loose.append((name, line))
        for op, value in rules:
            low = number(value)
            if op == "~=" or op == "==" and value.endswith(".*"):
                keep = value.removesuffix(".*").split(".") if op == "==" else value.split(".")[:-1]
                keep = number(".".join(keep))[:len(keep)] or (0,)
                deps.version(name, spec, line, low, number(".".join(map(str, (*keep[:-1], keep[-1] + 1)))))
            elif op in ("==", "===", "<="):
                deps.version(name, spec.removeprefix("=="), line, low, None)
    deps.finish()


def read_json(text):
    """(앞의 이름들, 이름, 글자나 참거짓 값, 줄 번호). 목록에 든 글자의 이름은 빈 글이다. 깨진 JSON도 읽을 수 있는 데까지 읽는다."""
    stack, opened, key, line, seen = [], [], None, 1, 0
    for m in TOKEN.finditer(text):
        line, seen = line + text.count("\n", seen, m.start()), m.start()
        sign = m[0]
        if sign[0] == "\\":  # 글자 밖의 역슬래시. 깨진 JSON이다
            continue
        if sign in ("{", "["):
            stack.append(key)
            opened.append(sign)
            key = None
        elif sign in ("}", "]"):
            if stack:
                stack.pop()
                opened.pop()
            key = None
        elif m[2]:
            key = m[1][:300]
        elif key is not None:
            yield tuple(stack[1:4]), key, sign if m[1] is None else m[1][:5000], line
            key = None
        elif opened and opened[-1] == "[" and m[1] is not None:
            yield tuple(stack[1:4]), "", m[1][:5000], line


def check_package(text, out):
    deps = Deps(out, "npm")
    for path, name, value, line in read_json(text):
        if path == ("scripts",):
            check_script(name, value, line, out)
        elif name and len(path) == 1 and path[0] in ("dependencies", "devDependencies", "optionalDependencies"):
            deps.name(name, line)
            if "://" in value or GIT.search(value):
                deps.link(value, line)
                continue
            if re.match(r"(?:file|workspace|link|npm|portal|patch|catalog):", value):
                continue
            if value.strip() in ("", "*", "x", "latest") or re.fullmatch(r">=?\s*[\d.]+", value.strip()):
                deps.loose.append((name, line))
            elif m := re.fullmatch(r"([\^~=v]?)\s*(\d[\w.-]{0,60})", value.strip()):
                sign, low = m[1], number(m[2])
                if "x" in m[2]:
                    sign = "~" if m[2].count(".") > 1 else "^"
                major, minor = low[:2]
                ceiling = {"^": (major + 1, 0, 0) if major else (0, minor + 1, 0), "~": (major, minor + 1, 0)}.get(sign)
                deps.version(name, value.strip(), line, low, ceiling)
    deps.finish()


def check_script(name, command, line, out):
    add_shell(out, lambda _at: line, command)
    if re.search(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"\\]*0", command):
        out.add("높음", "HTTPS 인증서를 확인하지 않음", line, "이 프로그램의 모든 접속에서 가짜 서버를 알아채지 못합니다.", "이 값을 지우고, 사설 인증서는 따로 등록합니다.",
                f'"{name}": "NODE_EXTRA_CA_CERTS=company-ca.pem node server.js"', "")
    if re.search(r"--inspect(?:-brk)?=(?:0\.0\.0\.0|\[?::\]?)(?=[:\s]|$)", command):
        out.add("높음", "디버거를 바깥에 엶", line, "디버거에 접속한 사람은 서버에서 아무 코드나 실행할 수 있습니다.", "내 컴퓨터에서만 접속하게 하고, 서비스에서는 켜지 않습니다.", f'"{name}": "node --inspect=127.0.0.1:9229 server.js"', "errors")


def check_go(text, out):
    deps, rows, block, moved, forks = Deps(out, "go"), [], "", {}, []
    for line, row in enumerate(text.split("\n"), 1):
        row = row[:1000].rstrip()
        if m := re.fullmatch(r"(\w+)\s*\(\s*(?://.*)?", row):
            block = m[1]
        elif row.strip() == ")":
            block = ""
        elif (block == "replace" or not block and row.startswith("replace")) and (m := GO_REPLACE.fullmatch(row)):
            local = m[2].startswith((".", "/"))
            moved[m[1]] = m[3] if m[2] == m[1] else None
            if not local and m[2] != m[1]:
                forks.append((m[1], m[2], line))
        elif (block == "require" or not block and row.startswith("require")) and (m := GO_ROW.fullmatch(row)):
            rows.append((m[1], m[2], line))
    for name, version, line in rows:
        deps.name(name, line)
        version = moved.get(name, version)
        if version:  # 다른 저장소로 바꿔 쓰면 버전으로는 알 수 없다
            deps.version(name, "v" + version, line, number(version), None)
    if forks:
        name, to, line = forks[0]
        more = f" 외 {len(forks) - 1}개" if len(forks) > 1 else ""
        out.add("낮음", f"다른 저장소의 코드로 바꿔 씀: {name}{more}", line, f"`{name}` 대신 `{to}`의 코드가 들어갑니다. 고치려고 일부러 바꾸는 일도 많지만, 원래 저장소의 보안 수정은 저절로 따라오지 않습니다.",
                "누가 관리하는 저장소인지 확인하고, 고친 것이 원래 저장소에 들어갔으면 이 줄을 지웁니다.", f"go mod edit -dropreplace={name}", "")


def newest_range(text):
    """Composer의 버전 범위 가운데 가장 높은 쪽: (가장 낮은 버전, 설치되지 않는 버전 또는 None). 알 수 없으면 None."""
    found = []
    for part in re.split(r"\s*\|\|?\s*", text.strip()):
        m = re.fullmatch(r"([\^~=v]{0,2})\s*(\d[\w.-]{0,60}?)(\.[*x])?(?:@\w+)?", part)
        if not m:
            return None
        low, sign, size = number(m[2]), m[1].strip("=v"), len(re.match(r"[\d.]+", m[2])[0].strip(".").split("."))
        if m[3] or sign == "~":
            keep = max(size if m[3] else size - 1, 1)
            top = (*low[:keep - 1], low[keep - 1] + 1, 0, 0)
        elif sign == "^":
            top = (low[0] + 1, 0, 0) if low[0] else (0, low[1] + 1, 0)
        else:
            top = None
        found.append((low, top))
    return max(found, key=lambda pair: pair[0])


def check_composer(text, out, problems):
    deps = Deps(out, "composer")
    for path, name, value, line in read_json(text):
        where = path[0] if path else ""
        if where == "scripts":
            check_script(name or path[-1], value, line, out)
        elif len(path) == 1 and where in ("require", "require-dev") and "/" in name:
            deps.name(name, line)
            if name in LEFT:
                out.add("낮음", f"더는 관리하지 않는 패키지: {name}", line, "새 취약점이 나와도 고친 버전이 나오지 않습니다.", f"`{LEFT[name]}`로 바꿉니다.", f"composer remove {name}\ncomposer require {LEFT[name]}", "")
            if name == "roave/security-advisories":  # 취약한 버전의 설치를 막는 패키지라 늘 최신을 쓴다
                continue
            if re.match(r"dev-|.*@dev\b", value) or value.strip() in ("", "*", "@dev") or re.fullmatch(r">=?\s*[\d.]+", value.strip()):
                deps.loose.append((name, line))
            elif found := newest_range(value):
                deps.version(name, value.strip(), line, *found)
        elif where == "repositories" and name == "url":
            if value.startswith("http://") and not LOCAL.match(value):
                deps.link(value, line)
        elif path == ("config",) and (name, value) in (("secure-http", "false"), ("disable-tls", "true")):
            out.add("높음", "암호화하지 않은 주소에서도 설치함", line, "같은 네트워크의 공격자가 중간에서 악성 패키지로 바꿔 보낼 수 있고, 설치하는 순간 실행됩니다.", "이 줄을 지웁니다. 사설 저장소라면 `cafile`로 그 인증서를 등록합니다.", '"cafile": "company-ca.pem"', "")
        elif path == ("config",) and (name, value) == ("allow-plugins", "true"):
            out.add("중간", "모든 플러그인의 코드를 실행함", line, "Composer 플러그인은 설치하는 동안 코드를 실행합니다. 새로 들어온 라이브러리의 플러그인도 묻지 않고 실행됩니다.", "쓰는 플러그인의 이름만 적습니다.", '"allow-plugins": { "phpstan/extension-installer": true }', "")
        elif where == "config" and len(path) > 1 and (path[1] in ("github-oauth", "gitlab-oauth", "gitlab-token", "bearer") or path[1] == "http-basic" and name == "password") and not PLACEHOLDER.match(value):
            problems.secrets.add(value)
            out.add("높음", "저장소 토큰을 파일에 적음", line, "이 파일은 저장소에 함께 올라갑니다. 볼 수 있는 사람은 누구나 이 토큰을 쓸 수 있습니다.",
                    "`auth.json`이나 `COMPOSER_AUTH` 환경 변수에 두고, 이미 올린 토큰은 폐기하고 새로 발급받습니다.", "composer config --global --auth github-oauth.github.com <새 토큰>", "")
    deps.finish()


def check_npmrc(text, out, problems):
    for line, row in enumerate(problems.rows, 1):
        m = re.fullmatch(r"\s*([^=\s#;][^=\s]{0,300})\s*=\s*(\S.*?)\s*", row[:3000])
        if not m:
            continue
        name, value = m[1], m[2].strip("\"'")
        if name.endswith("registry") and value.lower().startswith("http://") and not LOCAL.match(value):
            out.add("높음", "암호화하지 않은 주소에서 설치함", line, "같은 네트워크의 공격자가 중간에서 악성 패키지로 바꿔 보낼 수 있고, 설치하는 순간 실행됩니다.", "`https://` 주소를 씁니다.", "registry=https://registry.npmjs.org/", "")
        elif name == "strict-ssl" and value.lower() == "false":
            out.add("높음", "HTTPS 인증서를 확인하지 않고 설치함", line, "중간에서 악성 패키지로 바꿔 보내도 알 수 없습니다.", "이 줄을 지우고, 사설 저장소라면 그 인증서를 등록합니다.", "cafile=company-ca.pem", "")
        elif re.search(r"(?:^|:)_(?:authToken|auth|password)$", name) and not PLACEHOLDER.match(value):
            problems.secrets.add(value)
            out.add("높음", "저장소 토큰을 파일에 적음", line, "저장소를 볼 수 있는 사람이 이 토큰으로 패키지를 올리거나 비공개 패키지를 받을 수 있습니다.",
                    "환경 변수에서 읽고, 이미 올린 토큰은 폐기하고 새로 발급받습니다.", name + "=${NPM_TOKEN}", "")


def looks_like_deps(text) -> bool:
    if java.is_maven(text) or java.is_gradle(text) or ruby.is_lock(text) or ruby.is_gemfile(text):
        return True
    if text.lstrip()[:1] == "{":
        return bool(SECTION.search(text))
    if MODULE.search(text[:5000]) and re.search(r"^(?:go[ \t]+\d|require\b)", text, re.M):
        return True
    rows = [r for r in (re.sub(r"(?:^|\s)#.*", "", row[:2000]).strip() for row in text.split("\n")[:300]) if r]
    if rows and NPMRC.match(rows[0]):
        return True
    return bool(rows) and any(re.search(r"(?:[=~]=|>=)\s*\d|^--(?:index-url|extra-index-url|trusted-host)\b", r) for r in rows) and all(
        OPTION.match(r) or "://" in r or REQUIREMENT.fullmatch(r.rstrip("\\ ")) for r in rows)


def check(text: str) -> Problems:
    problems = Problems(text, "deps")
    out = Out(problems, "deps")
    if text.lstrip()[:1] == "{":
        if COMPOSER.search(text):
            check_composer(text, out, problems)
        else:
            check_package(text, out)
    elif text.lstrip()[:1] == "<":
        java.check_maven(text, java.Java(Deps(out, "maven"), out, problems))
    elif ruby.is_lock(text):
        ruby.check_lock(text, Deps(out, "gem"))
    elif ruby.is_gemfile(text):
        deps = Deps(out, "gem")
        ruby.check_gemfile(text, deps, out)
        deps.finish()
    elif java.is_gradle(text):
        java.check_gradle(text, java.Java(Deps(out, "gradle"), out, problems))
    elif MODULE.search(text[:5000]):
        check_go(text, out)
    elif NPMRC.search(text):
        check_npmrc(text, out, problems)
    else:
        check_requirements(text, out)
    return problems
