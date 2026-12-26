"""도커 이미지 파일 살펴보기: `docker save`로 만든 tar를 풀지 않고 읽어, 층마다 남은 비밀 파일과 알려진 취약점이 있는 라이브러리를 찾는다. 뒤의 층에서 지운 것도 꺼낼 수 있다.

    python -m lab.image_file image.tar

이미지를 실행하지 않고, 파일을 디스크에 풀지도 않는다. 비밀 값은 가리고 어디에 있는지만 적는다.
"""

import argparse
import gzip
import io
import json
import re
import sys
import tarfile
import zlib
from pathlib import Path

from lab import image_libs
from lab.code_base import KNOWN_KEY
from lab.container_tool import Look, finish, table, text_of, words
from lab.pcap_base import clean

MAX_JSON, MAX_READ, MAX_FILES, MAX_LAYERS, MAX_MANIFESTS = 4_000_000, 65_536, 500_000, 200, 20
MAX_WEB, MAX_FULL = 400_000_000, 40_000_000_000  # 압축을 푼 크기의 한도: 화면에 올린 것과 명령으로 읽는 것
BROKEN = (tarfile.TarError, OSError, EOFError, zlib.error, KeyError, ValueError, UnicodeError, RecursionError)
KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY-----(?:\s{0,4}[\w-]{1,30}: [^\n]{0,200}){0,3}[\s\\nr]{0,10}[A-Za-z0-9+/=]{40}")
# 이름만 보아도 비밀이 든 것과, 정말 들어 있는지 볼 글
NAMED = [(re.compile(r"/\.env(?:\.(?!example|sample|template|dist)[\w-]{1,40})?$", re.I), None, "환경 변수 파일"), (re.compile(r"/\.npmrc$|/\.yarnrc(?:\.yml)?$"), re.compile(r"_auth|authToken", re.I), "패키지 저장소의 열쇠"), (re.compile(r"/\.pypirc$|/pip\.conf$"), re.compile(r"password|://[^/\s:@]{1,60}:[^@\s]{3,}@", re.I), "패키지 저장소의 열쇠"),
         (re.compile(r"/\.git-credentials$"), re.compile(r"://[^/\s:@]{0,60}:[^@\s]{3,}@"), "Git 저장소의 비밀번호"), (re.compile(r"/[._]netrc$"), re.compile(r"\bpassword\s", re.I), "서버의 비밀번호"), (re.compile(r"/\.aws/credentials$"), re.compile(r"aws_secret_access_key", re.I), "AWS의 열쇠"),
         (re.compile(r"/\.docker/config\.json$"), re.compile(r'"auth"\s{0,5}:\s{0,5}"[^"]{4}'), "이미지 저장소의 열쇠"), (re.compile(r"/\.kube/config$|/kubeconfig$"), re.compile(r"client-key-data|\btoken:"), "쿠버네티스의 열쇠"), (re.compile(r"/\.pgpass$|/\.my\.cnf$"), re.compile(r":[^:\s]{4,}$|password", re.I | re.M), "데이터베이스의 비밀번호")]
PAIR = re.compile(r"^[ \t]{0,20}(?:export[ \t]{1,5})?(\w{1,80})[ \t]{0,5}=[ \t]{0,5}(\S[^\n]{0,2000})", re.M)
SHELL_HISTORY = re.compile(r"/\.(?:ba|z|a)?sh_history$|/\.(?:mysql|psql|python)_history$")
# 라이브러리나 운영체제가 시험용으로 함께 싣는 열쇠
SHIPPED = re.compile(r"snakeoil|/(?:usr/(?:lib|share|local/lib)|node_modules|site-packages|dist-packages|vendor|gems|testdata|tests?|examples?|fixtures|doc)/")
TOO_LATE = "지금 다시 만들어도 이미 올린 이미지에서는 나옵니다."


def is_image(data):
    """이미지 파일로 보이는지. gzip으로 묶은 것은 앞부분만 풀어 본다."""
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as box:
                head = box.read(600)
        except BROKEN:
            return False
        return head[257:262] == b"ustar" and head.startswith((b"blobs/", b"manifest.json", b"oci-layout")) or bool(re.match(rb"[0-9a-f]{64}[/.]", head))
    return data[257:262] == b"ustar" and (b"manifest.json" in data or b"oci-layout" in data)


class Counted:
    """푼 크기를 세다가 한도를 넘으면 멈춘다. 압축 폭탄 대비."""

    def __init__(self, file, budget):
        self.file, self.budget = file, budget

    def read(self, size=-1):
        data = self.file.read(size)
        self.budget[0] -= len(data)
        if self.budget[0] < 0:
            raise TooBig
        return data


class TooBig(Exception):
    pass


class Image:
    def __init__(self, outer, budget):
        self.outer, self.budget, self.look, self.files, self.left = outer, budget, Look(), 0, {}
        self.notes, self.libs, self.count = [], {}, 0

    def open(self, name):
        found = self.outer.extractfile(name)
        if found is None:
            raise ValueError("이미지 파일의 짜임새가 이상합니다.")
        return found

    def json(self, name):
        value = json.loads(self.open(name).read(MAX_JSON))
        if not isinstance(value, (dict, list)):
            raise ValueError("이미지 파일의 짜임새가 이상합니다.")
        return value

    def has(self, name):
        try:
            return self.outer.getmember(name).isfile()
        except KeyError:
            return False

    def parts(self):
        """[(이름, 설정, [층의 자리])]. docker save의 manifest.json이나 OCI의 index.json을 읽는다."""
        if self.has("manifest.json"):
            rows = self.json("manifest.json")
            return [(next(iter(words(r, "RepoTags")), ""), self.json(text_of(r, "Config")), words(r, "Layers")) for r in rows[:MAX_MANIFESTS] if isinstance(r, dict)] if isinstance(rows, list) else []
        blob = lambda row: "blobs/" + text_of(row, "digest").replace(":", "/", 1)
        out, seen, waiting = [], 0, [("", row) for row in words_of(self.json("index.json"), "manifests")][:100]
        while waiting and len(out) < MAX_MANIFESTS:  # 목록 안에 목록이 있기도 하다
            name, row = waiting.pop(0)
            seen += 1
            name = name or text_of(row, "annotations", "org.opencontainers.image.ref.name") or text_of(row, "annotations", "io.containerd.image.name")
            if text_of(row, "platform", "os") == "unknown" or not self.has(blob(row)):  # 서명과 만든 기록
                continue
            inner = self.json(blob(row))
            if words_of(inner, "layers"):
                out.append((name, self.json(blob(inner.get("config"))), [blob(part) for part in words_of(inner, "layers")]))
            elif seen < 100:
                waiting += [(name, part) for part in words_of(inner, "manifests")][:100]
        return out

    def read(self, name, config, layers):
        history = [h if isinstance(h, dict) else {} for h in words_of(config, "history")][:1000]
        made = [(n, text_of(h, "created_by")) for n, h in enumerate(history, 1) if h.get("empty_layer") is not True]
        self.left, self.libs = {}, {}
        for n, spot in enumerate(layers[:MAX_LAYERS]):
            number, by = made[n] if n < len(made) else (n + 1, "")
            try:
                self.layer(number, by, spot)
            except TooBig:
                self.notes.append(f"푼 크기가 한도를 넘어 {number}번째 층에서 멈췄습니다. 그 뒤의 층은 보지 못했습니다. 큰 이미지는 아래의 명령으로 살펴보세요.")
                break
            except BROKEN:
                self.notes.append(f"{number}번째 층을 읽지 못했습니다. zstd로 묶은 층은 읽지 못합니다.")
        self.look.image({"RepoTags": [name] if name else [], "Id": "이름 없음", "Config": table(config, "config")})
        for path, (title, severity, number, by, source, why, good) in self.left.items():
            later = f" {self.how[path]}" if path in self.how else ""
            self.look.add(severity, title, f"이미지 {clean(name, 80) or '이름 없음'}, {number}번째 층(아래부터)" + (f": {by[:200]}" if by else ""), source, why + later, good)
        self.count += image_libs.check(self.look, f"이미지 {clean(name, 80) or '이름 없음'}", self.libs)
        before = len(self.look.issues)
        rows = [text_of(h, "created_by") for h in reversed(history)]
        if rows:
            self.look.layers(rows, True)
        names = {path.rpartition("/")[2] for path in self.left}
        self.look.issues[before:] = [i for i in self.look.issues[before:] if not (i.title == "비밀 파일이 층에 들어 있음" and any(f"`{base}`" in i.why for base in names))]  # 파일을 직접 보았다
        user = text_of(config, "config", "User")
        if user.partition(":")[0] in ("", "0", "root"):
            self.look.add("낮음", "관리자로 실행함", f"이미지 {clean(name, 80) or '이름 없음'}", f'"User": "{user}"', "켤 때 계정을 정하지 않으면 관리자로 돕니다.", "# Dockerfile의 끝에\nUSER 1000")
        return len(rows)

    def layer(self, number, by, spot):
        raw = self.open(spot)
        head = raw.read(2)
        raw.seek(0)
        plain = Counted(gzip.GzipFile(fileobj=raw) if head == b"\x1f\x8b" else raw, self.budget)
        here = set()
        with tarfile.open(fileobj=plain, mode="r|") as box:
            for item in box:
                box.members = []  # 큰 층에서 목록이 쌓이지 않게
                self.files += 1
                if self.files > MAX_FILES:
                    raise TooBig
                path = "/" + item.name.removeprefix("./").strip("/")
                folder, _, base = path.rpartition("/")
                if base == ".wh..wh..opq":
                    self.removed(folder + "/", number, here)
                elif base.startswith(".wh."):
                    self.removed(f"{folder}/{base[4:]}", number, here)
                elif item.isfile():
                    if (most := image_libs.limit_of(path)) and len(self.libs) < image_libs.MAX_LIBS:
                        found = image_libs.libraries(path, box.extractfile(item).read(most)) if item.size <= max(most, 1_000_000) else []
                        self.libs[path] = (number, found)
                        continue
                    if path in self.left:
                        self.how.setdefault(path, f"{number}번째 층에서 다른 내용으로 바꿨지만, 앞의 내용은 앞의 층에 그대로 있습니다.")
                    elif found := self.judge(path, item.size, box.extractfile(item).read(MAX_READ) if 0 < item.size <= 1_000_000 else b""):
                        here.add(path)
                        self.left[path] = (*found[:2], number, by, *found[2:])

    def removed(self, path, number, here):
        for old in [p for p, (layer, _found) in self.libs.items() if layer < number and (p == path or p.startswith(path.rstrip("/") + "/"))]:
            del self.libs[old]
        for old in self.left:
            if old not in here and (old == path or old.startswith(path.rstrip("/") + "/")):
                self.how.setdefault(old, f"{number}번째 층에서 지웠지만, 층은 쌓이기만 하므로 앞의 층에서 그대로 꺼낼 수 있습니다.")

    def judge(self, path, size, data):
        """(제목, 심각도, 보여 줄 것, 까닭, 고치는 법). 괜찮으면 None."""
        shown = f"{path} ({size:,}바이트)"
        if re.search(r"/\.git/HEAD$", path) and data.startswith(b"ref:"):
            return "코드의 옛 기록이 통째로 들어 있음", "중간", path.removesuffix("/HEAD") + "/", "`.git` 폴더에는 지금까지의 모든 커밋이 있습니다. 예전에 적었다가 지운 비밀번호도 나옵니다.", "# .dockerignore\n.git"
        if not data or b"\0" in data[:2000]:
            return None
        text, shipped = data.decode("utf-8", "replace"), bool(SHIPPED.search(path))
        good = f"# .dockerignore에 적어 들어가지 않게 하고, 필요한 값은 켤 때 넘깁니다. 들어 있던 값은 새로 만듭니다.\n**/{path.rpartition('/')[2]}"
        for pattern, inside, what in NAMED:
            if not pattern.search(path) or shipped:
                continue
            if inside is None:
                secrets = [name for name, value in PAIR.findall(text)[:300] if self.look.secret(name, value.strip())]
                if secrets:
                    return "비밀 파일이 층에 들어 있음", "높음", f"{shown}: {', '.join(secrets[:6])}" + (f" 외 {len(secrets) - 6}개" if len(secrets) > 6 else ""), f"{what}입니다. {TOO_LATE}", good
                return "설정 파일이 층에 들어 있음", "낮음", shown, "비밀 값은 찾지 못했지만, 나중에 값을 적으면 이미지에 함께 들어갑니다.", good
            if inside.search(text):
                return "비밀 파일이 층에 들어 있음", "높음", shown, f"{what}이(가) 들어 있습니다. {TOO_LATE}", good
        if KEY.search(text):
            if shipped:
                return "시험용으로 딸려 온 열쇠", "낮음", shown, "라이브러리나 운영체제의 꾸러미에 시험용으로 딸려 온 열쇠로 보입니다. 누구나 아는 열쇠이니 우리 서버에 쓰지만 않으면 됩니다.", ""
            return "비밀 파일이 층에 들어 있음", "높음", shown, f"열쇠(개인 키)가 들어 있습니다. {TOO_LATE}", good
        if (m := KNOWN_KEY.search(text)) and not shipped and not m[0].endswith("EXAMPLE"):
            return "비밀 값이 적힌 파일이 있음", "높음", shown + ": " + m[0][:4] + "****", f"클라우드나 다른 서비스의 열쇠로 보이는 글이 있습니다. {TOO_LATE}", good
        if SHELL_HISTORY.search(path) and len(text.strip()) > 20:
            return "셸에 친 명령의 기록이 들어 있음", "낮음", shown, "컨테이너 안에서 손으로 작업한 뒤 그대로 이미지로 만든 것으로 보입니다. 명령에 적은 비밀번호가 남았을 수 있습니다.", "# 손으로 고친 컨테이너를 docker commit 하지 않고 Dockerfile로 만듭니다."
        return None

    @property
    def how(self):
        """길 → 뒤의 층에서 어떻게 되었는지"""
        return self.__dict__.setdefault("_how", {})


def words_of(value, key):
    value = value.get(key) if isinstance(value, dict) else None
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def look_image(file, limit=MAX_WEB):
    """file: 앞뒤로 옮겨 다니며 읽을 수 있는 파일."""
    try:
        with tarfile.open(fileobj=file, mode="r:*") as outer:
            image = Image(outer, [limit])
            parts, count = image.parts(), 0
            if not parts:
                raise ValueError
            for name, config, layers in parts:
                image._how = {}
                count += image.read(name, config, layers)
    except TooBig:
        raise ValueError("압축을 푼 크기가 한도를 넘습니다. 아래의 명령으로 살펴보세요.") from None
    except BROKEN:
        raise ValueError("이미지 파일로 읽지 못했습니다. `docker save 이름 -o image.tar`로 만든 파일을 그대로 넣어 주세요. `docker export`로 만든 파일에는 층이 없습니다.") from None
    image.look.notes += [*image.notes, *filter(None, [image_libs.note(image.count)])]
    return finish(image.look, [], [("이미지", len(parts)), ("이미지의 층", count), ("파일", image.files), *([("라이브러리", image.count)] if image.count else [])])


def as_text(looked, name):
    lines = [f"도커 이미지 보고서: {name}", ", ".join(f"{what} {n:,}개" for what, n in looked.read), ""]
    for n, i in enumerate(looked.issues, 1):
        lines += [f"{n}. [{i.severity}] {i.title}", f"   위치: {i.where}", f"   {i.source}", f"   이유: {i.why}", *(f"   고치기: {row}" for row in i.good.split("\n") if row), ""]
    if not looked.issues:
        lines += ["비밀 파일과 알려진 취약점이 있는 라이브러리를 찾지 못했습니다.", ""]
    return "\n".join([*lines, *looked.notes]).replace("`", "")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lab.image_file", description="docker save로 만든 이미지 파일에서 층마다 남은 비밀 파일과 오래된 라이브러리 찾기")
    parser.add_argument("file", help="docker save 이름 -o image.tar 로 만든 파일")
    parser.add_argument("--out", help="보고서를 저장할 텍스트 파일")
    args = parser.parse_args(argv)
    try:
        with open(args.file, "rb") as file:
            text = as_text(look_image(file, MAX_FULL), Path(args.file).name)
    except (OSError, ValueError) as exc:
        print(f"분석하지 못했습니다: {str(exc).replace('`', '')}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"보고서를 저장했습니다: {args.out}")
    else:
        sys.stdout.reconfigure(errors="replace")  # 한글 Windows 콘솔에 없는 글자 대비
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
