"""라이브러리가 나온 기록 살펴보기: npm과 PyPI가 공개하는 발행 기록에서, 만든 사람의 계정을 빼앗겼을 때 남는 흔적을 찾는다.

코드를 읽지 않고 언제, 누가, 어떤 방법으로 올렸는지만 본다. 저장소에 요청을 보내지 않고, 붙여 넣은 기록은 저장하지 않는다.
"""

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import render_template, request

from lab.code_deps import STOLEN
from lab.pcap_base import SEVERITY_ORDER, clean
from lab.run_log import say
from lab.sent import sent_text
from lab.ssh_tool import Finding

HIGH, MIDDLE, LOW = "높음", "중간", "낮음"
MAX_TEXT, RECENT, SHOWN, DAY = 20_000_000, 30, 20, 86_400
COMMANDS = """\
curl -s https://registry.npmjs.org/이름 > npm.json
curl -s -H "Accept: application/vnd.pypi.simple.v1+json" https://pypi.org/simple/이름/ > pypi.json"""
AUTO = ("preinstall", "install", "postinstall")
STABLE = re.compile(r"v?\d{1,9}(?:\.\d{1,9}){0,4}(?:\.post\d{1,5})?")
ROBOT = re.compile(r"npm-oidc-no-reply@|\bGitHub Actions\b|\bGitLab CI", re.I)
SDIST = re.compile(r"(?P<name>.{1,200})-(?P<version>[^-]{1,100})\.(?:tar\.(?:gz|bz2|xz|Z)|zip|tgz)")
WHEEL = re.compile(r"[^-]{1,200}-(?P<version>[^-]{1,100})-.{1,300}\.whl")
WAIT = "그 판을 며칠 쓰지 않고 앞의 판에 묶어 둡니다. 빼앗긴 계정으로 올린 판은 대개 며칠 안에 알려지고 지워집니다. "


@dataclass
class Release:
    version: str
    at: float
    who: str = ""  # 올린 계정
    robot: bool = False
    proof: bool | None = None  # 어디에서 지었는지의 증명. 모르면 None
    scripts: dict = field(default_factory=dict)
    needs: dict = field(default_factory=dict)
    size: int = 0
    files: int = 0
    note: str = ""  # deprecated, yanked
    gone: bool = False


@dataclass
class Looked:
    name: str
    place: str
    latest: str
    releases: list
    findings: list
    counts: list
    notes: list


def when(text):
    try:
        at = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, OverflowError):
        return 0


def day(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M") if at else "모름"


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def person(value):
    """npm의 사람 칸은 {name, email}이거나 `이름 <메일>`이다. 메일은 읽고 버린다."""
    if isinstance(value, dict):
        return str(value.get("name") or "")[:80], bool(ROBOT.search(f"{value.get('name')} {value.get('email')}")) or "trustedPublisher" in value
    text = str(value or "")
    return re.sub(r"\s{0,3}<[^>]{0,200}>?", "", text[:300])[:80], bool(ROBOT.search(text[:300]))


def read_npm(data):
    times, out = as_dict(data.get("time")), []
    versions = as_dict(data.get("versions"))
    for version, v in versions.items():
        v = as_dict(v)
        dist = as_dict(v.get("dist"))
        who, robot = person(v.get("_npmUser"))
        scripts = {k: str(c)[:2000] for k, c in as_dict(v.get("scripts")).items() if k in AUTO}
        out.append(Release(str(version)[:100], when(times.get(version)), who, robot, "attestations" in dist, scripts, {**as_dict(v.get("dependencies")), **as_dict(v.get("optionalDependencies"))}, as_number(dist.get("unpackedSize")), as_number(dist.get("fileCount")),
                           str(v["deprecated"])[:300] if v.get("deprecated") else ""))
    for version, at in times.items():
        if version not in versions and version not in ("created", "modified", "unpublished"):
            out.append(Release(str(version)[:100], when(at), gone=True))
    if gone := as_dict(times.get("unpublished")):
        out += [Release(str(v)[:100], when(gone.get("time")), gone=True) for v in list(gone.get("versions") or [])[:2000]]
    return out


def read_pypi(data):
    found = {}
    for f in data["files"]:
        f = as_dict(f)
        m = WHEEL.fullmatch(str(f.get("filename"))) or SDIST.fullmatch(str(f.get("filename")))
        if not m:
            continue
        at, r = when(f.get("upload-time")), found.setdefault(m["version"], Release(m["version"], 0, proof=True))
        r.at = min(r.at or at, at)
        r.proof = r.proof and bool(f.get("provenance"))
        r.files += 1
        r.size = max(r.size, as_number(f.get("size")))
        if f.get("yanked"):
            r.note = f["yanked"][:300] if isinstance(f["yanked"], str) else "까닭을 적지 않음"
    return list(found.values())


def read_releases(text):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise ValueError("JSON으로 읽지 못했습니다. 아래 명령으로 받은 파일을 그대로 넣어 주세요.") from None
    if isinstance(data, dict) and isinstance(data.get("versions"), dict):
        if not isinstance(data.get("time"), dict):
            raise ValueError("언제 나왔는지가 빠진 npm 기록입니다. 줄인 형식(`application/vnd.npm.install-v1+json`)이 아니라 그냥 받은 것을 넣어 주세요.")
        return "npm", data, read_npm(data)
    if isinstance(data, dict) and isinstance(data.get("files"), list):
        return "PyPI", data, read_pypi(data)
    if isinstance(data, dict) and isinstance(data.get("time"), dict) and "unpublished" in data["time"]:
        return "npm", data, read_npm(data)
    raise ValueError("npm이나 PyPI의 발행 기록이 아닙니다. 아래 명령으로 받은 파일을 넣어 주세요.")


def row(r, more=""):
    return f"{r.version}  {day(r.at)}" + (f"  {say(r.who, 60)}" if r.who else "") + (f"  {more}" if more else "")


def smaller(a, b):
    """b가 a의 고친 판(마지막 자리만 다름)인지."""
    x, y = a.split("."), b.split(".")
    return len(x) == len(y) == 3 and x[:2] == y[:2]


def judge(live):
    """앞의 판들을 평소로 삼아, 최근 판에서 평소와 달라진 것을 찾는다."""
    out, start = [], max(1, len(live) - RECENT)

    def add(*args):
        out.append(Finding(*args))

    for n in range(start, len(live)):
        now, before = live[n], live[:n]
        near = before[-5:]
        fresh = bool(now.who) and not now.robot and len(before) >= 5 and now.who not in {r.who for r in before}
        slept = (now.at - before[-1].at) / DAY if now.at and before[-1].at else 0
        script = {k: c for k, c in now.scripts.items() if not any(r.scripts for r in near)}
        line = [r for r in before if r.version.split(".")[0] == now.version.split(".")[0]][-3:]  # 옛 판의 줄기는 따로 올리는 곳이 많다
        dropped = now.proof is False and len(line) == 3 and all(r.proof for r in line)
        added = [d for d in now.needs if all(d not in r.needs for r in near)] if near[-1].needs is not None else []
        signs = [s for s, on in (("처음 보는 계정", fresh), (f"{slept:,.0f}일 만의 새 판", slept > 365), ("새 설치 스크립트", script), ("사라진 출처 증명", dropped), (f"새로 부르는 라이브러리 {len(added)}개", added and smaller(near[-1].version, now.version))) if on]
        if script and len(signs) > 1 or dropped and (fresh or script) or len(signs) > 2:
            add(HIGH, "평소와 다른 점이 한 판에 겹침", [row(now, ", ".join(signs))] + [f"{k}: {say(c, 200)}" for k, c in script.items()],
                "한 가지씩은 흔히 있는 일이지만, 한 판에 겹치는 일은 드뭅니다. 만든 사람의 계정을 빼앗아 올린 판이 대개 이런 모양입니다. 새로 온 동료가 오랜만에 손본 판일 수도 있습니다.",
                WAIT + "프로젝트의 저장소에 같은 판의 태그와 설명이 있는지 보고, 받은 파일은 `설치된 라이브러리 살펴보기`에 넣어 봅니다.", f"npm install 이름@{before[-1].version} --save-exact --ignore-scripts")
            continue
        if script:
            add(MIDDLE, "설치할 때 실행되는 명령이 새로 생김", [row(now)] + [f"{k}: {say(c, 200)}" for k, c in script.items()], "바로 앞의 다섯 판에는 없던 명령입니다. npm 11까지는 라이브러리를 부르지 않고 설치만 해도 내 컴퓨터와 빌드 서버에서 실행됩니다. npm 12(2026년 7월)부터는 `allowScripts`에 허락한 것만 실행됩니다. C로 짠 부품을 짓거나 내려받으려고 넣기도 합니다.",
                "명령이 부르는 파일을 읽습니다. npm 11이라면 스크립트가 돌지 않게 해 두거나 12로 올립니다.", "npm config set ignore-scripts true")
        if dropped:
            add(MIDDLE, "어디에서 지었는지의 증명이 사라짐", [row(line[-1], "증명 있음"), row(now, "증명 없음")], "앞의 판들은 저장소의 자동 작업에서 지었다는 증명이 붙어 있었습니다. 이 판은 누군가 손으로 올렸거나 다른 곳에서 올렸습니다. 훔친 토큰으로 올리면 이렇게 됩니다. 자동 작업이 고장 나서 손으로 올리기도 합니다.",
                WAIT + "저장소에 같은 판의 태그가 있는지 봅니다.", "npm audit signatures")
        if fresh:
            add(LOW, "처음 보는 계정이 올린 판", [row(now, f"앞에서 올린 사람: {', '.join(say(w, 40) for w, _ in Counter(r.who for r in before if r.who).most_common(3))}")], "이 라이브러리에 올린 적 없던 계정입니다. 함께 만드는 사람이 늘었을 때도 이렇게 되고, 넘겨받은 사람이 나중에 나쁜 코드를 넣은 일도 있었습니다(2018년 event-stream).",
                "프로젝트의 저장소에서 그 사람이 오래 함께해 왔는지 봅니다.", "")
        if slept > 730 and not fresh:
            add(LOW, "두 해 넘게 멈췄다가 나온 판", [row(before[-1]), row(now, f"{slept:,.0f}일 만")], "오래 쉰 계정은 비밀번호가 새었거나, 메일 주소의 도메인이 만료되어 남이 되찾기를 할 수 있습니다. 보안 문제를 고치려고 오랜만에 낸 판일 때가 더 많습니다.", "저장소의 바뀐 줄이 설명과 맞는지 봅니다.", "")
        if added and smaller(near[-1].version, now.version) and slept > 180:
            add(LOW, "오랜만에 나온 고친 판이 새 라이브러리를 부름", [row(now, ", ".join(say(d, 60) for d in added[:5]))], "마지막 자리만 올린 판은 `^`나 `~`로 적어 둔 곳에 저절로 들어갑니다. 나쁜 코드는 그 판이 아니라 새로 부르는 라이브러리에 숨기도 합니다.", "새로 부르는 라이브러리가 언제 처음 나왔는지 봅니다. 며칠 전에 나온 것이면 쓰지 않습니다.", "")
    return joined(out)


def joined(found):
    """낮은 것은 제목마다 하나로 묶고 새것부터 다섯 줄만 보여 준다."""
    out, low = [], {}
    for f in found[::-1]:
        if f.severity != LOW:
            out.append(f)
        elif f.title in low:
            low[f.title].proof += f.proof if len(low[f.title].proof) + len(f.proof) <= 6 else []
        else:
            low[f.title] = f
            out.append(f)
    return out


def judge_rest(data, place, releases, live):
    out = []
    latest = str(as_dict(data.get("dist-tags")).get("latest", ""))
    if any("security" in r.version and r.version.startswith("0.0.1") for r in live) and re.search(r"-security", latest):
        out.append(Finding(HIGH, "npm이 나쁜 코드로 보고 비운 이름", [f"latest: {say(latest, 60)}"], "`0.0.1-security`는 npm이 악성 라이브러리를 지운 뒤 아무도 그 이름을 쓰지 못하게 올려 둔 빈 판입니다. 내 프로젝트가 이 이름을 부르고 있었다면 지워지기 전의 판을 실행했을 수 있습니다.",
                           "어디에서 부르는지 잠금 파일에서 찾아 지웁니다. 설치했던 컴퓨터의 토큰과 비밀번호를 바꿉니다.", "npm ls 이름"))
    first = min((r.at for r in live[-RECENT:] if r.at), default=0)
    name = str(data.get("name", ""))
    known = STOLEN.get("pip:" + re.sub(r"[-_.]{1,20}", "-", name).lower() if place == "PyPI" else name, ())
    bad = [r for r in releases if r.version in known]
    if bad:
        out.append(Finding(HIGH, "나쁜 코드가 들어 있던 것으로 알려진 판이 있음", [row(r, "지금은 없음" if r.gone else "아직 받을 수 있음") for r in bad[-6:]], "공개된 악성 라이브러리 목록(OSV, 2026-12-26에 받음)에 있는 판입니다. 다른 판은 괜찮을 수 있지만, 이 판을 한 번이라도 설치한 컴퓨터에서는 코드가 실행되었습니다.",
                           "잠금 파일의 지난 기록과 빌드 기록에서 이 판 번호를 찾습니다. 있으면 그 컴퓨터에 있던 토큰과 비밀번호를 다른 컴퓨터에서 바꿉니다.", "git log -S '이름@판번호' -- package-lock.json"))
    gone = [r for r in releases if r.gone and r.at >= first and live and r not in bad]
    if gone:
        out.append(Finding(MIDDLE, "올렸다가 지운 판이 있음", [row(r, "지금은 없음") for r in gone[-6:]] + ([f"모두 {len(gone):,}개"] if len(gone) > 6 else []), "잘못 올려 스스로 지웠거나, 나쁜 코드가 들어 있어 npm이 지운 것입니다. 이 기록만으로는 어느 쪽인지 알 수 없습니다. 그 사이에 설치한 컴퓨터에는 남아 있습니다.",
                           "잠금 파일과 빌드 기록에 이 판 번호가 있는지 찾습니다. 있으면 라이브러리의 이름과 판 번호로 알려진 사고가 있는지 봅니다.", "git log -S '이름@판번호' -- package-lock.json"))
    top = next((r for r in live if r.version == latest), None) if place == "npm" else next((r for r in reversed(live) if STABLE.fullmatch(r.version)), None)
    if top and top.note:
        out.append(Finding(MIDDLE, "가장 새 판을 쓰지 말라고 적혀 있음", [row(top), say(top.note, 200)], "만든 사람이 이 라이브러리나 이 판을 더는 쓰지 말라고 알렸습니다. 구멍이 나와도 고쳐지지 않을 수 있습니다.", "적힌 까닭을 읽고 대신 쓸 것으로 옮깁니다.", ""))
    held = [r for r in live[-RECENT:] if r.note and r is not top]
    if held:
        out.append(Finding(LOW, "만든 사람이 거둔 판이 있음", [row(r, say(r.note, 120)) for r in held[-5:]], "지우지는 않았지만 쓰지 말라고 표시한 판입니다. 이미 잠금 파일에 적힌 곳에는 그대로 설치됩니다.", "잠금 파일에 이 판이 있으면 까닭을 읽고 올립니다.", ""))
    return out


def look_releases(text):
    text = text.strip().lstrip("\ufeff")
    if not text:
        raise ValueError("발행 기록을 붙여 넣거나 파일을 골라 주세요.")
    if len(text) > MAX_TEXT:
        raise ValueError("기록이 너무 큽니다. 20MB까지 봅니다.")
    place, data, releases = read_releases(text)
    if not releases:
        raise ValueError("나온 판이 하나도 적혀 있지 않습니다.")
    releases.sort(key=lambda r: r.at)
    live = [r for r in releases if not r.gone]
    findings = judge([r for r in live if STABLE.fullmatch(r.version)]) + judge_rest(data, place, releases, live) if live else [
        Finding(MIDDLE, "이름만 남고 모든 판이 지워짐", [row(r, "지금은 없음") for r in releases[-5:]], "만든 사람이나 npm이 통째로 지웠습니다. 얼마 뒤에는 다른 사람이 같은 이름으로 새 판을 올릴 수 있습니다.", "이 이름을 부르는 곳을 모두 찾아 지웁니다.", "")]
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    latest = str(as_dict(data.get("dist-tags")).get("latest", "")) or next((r.version for r in reversed(live) if STABLE.fullmatch(r.version)), "")
    people = Counter(r.who for r in live if r.who)
    looked = Looked(say(str(data.get("name", "")), 100), place, say(latest, 60), releases[::-1][:SHOWN], findings[:60], [("나온 판", len(live)), ("지운 판", len(releases) - len(live))] + ([("올린 계정", len(people))] if people else []), [])
    note = looked.notes.append
    note(f"정식 판 가운데 최근 {RECENT}개를 그 앞의 판들과 견줬습니다. `beta`나 `rc`가 붙은 판은 표에만 나옵니다.")
    if place == "PyPI":
        note("PyPI는 누가 올렸는지와 설치할 때 무엇이 실행되는지를 이 기록에 적지 않습니다. 멈췄던 기간과 증명, 거둔 판만 봤습니다.")
    note("코드를 읽은 것이 아닙니다. 평소와 같은 계정과 방법으로 올린 나쁜 판은 여기에서 보이지 않습니다. 새 판이 나오고 며칠 뒤에 올리는 것만으로도 많은 사고를 피합니다.")
    return looked


def is_release(text):
    head = text[:3000].lstrip("\ufeff \r\n\t")
    if not head.startswith("{"):
        return False
    if re.search(r'"dist-tags"\s?:', text[:200_000]) and re.search(r'"(?:versions|time)"\s?:\s?\{', text[:2_000_000]):
        return True
    return '"files"' in head and bool(re.search(r'"(?:core-metadata|data-dist-info-metadata|upload-time)"\s?:', head))


def as_text(looked):
    lines = [f"라이브러리 발행 기록 보고서: {looked.name} ({looked.place})", f"가장 새 판: {looked.latest}", ""]
    for n, f in enumerate(looked.findings, 1):
        lines += [f"{n}. [{f.severity}] {f.title}", *(f"   {p}" for p in f.proof), f"   이유: {f.why}", f"   할 일: {f.fix}", ""]
    if not looked.findings:
        lines += ["확인할 것을 찾지 못했습니다. 안전하다는 보증은 아닙니다.", ""]
    return "\n".join(lines + looked.notes).replace("`", "") + "\n"


def packument(name, rows, gone=()):
    """(판, 시각, 올린 계정, 설치 스크립트, 증명, 부르는 것)을 npm이 돌려주는 모양으로."""
    time = {"created": rows[0][1], "modified": rows[-1][1], **{v: at for v, at, *_ in rows}, **dict(gone)}
    versions = {}
    for version, at, who, scripts, proof, needs in rows:
        dist = {"tarball": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz", "fileCount": 6 + bool(scripts), "unpackedSize": 18_400 + 9_100 * bool(scripts)}
        if proof:
            dist["attestations"] = {"url": f"https://registry.npmjs.org/-/npm/v1/attestations/{name}@{version}", "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}
        versions[version] = {"name": name, "version": version, "scripts": {"test": "node test.js", **scripts}, "dependencies": needs, "_npmUser": {"name": who, "email": f"{who}@mail.example"}, "dist": dist}
    return json.dumps({"_id": name, "name": name, "dist-tags": {"latest": rows[-1][0]}, "versions": versions, "time": time}, ensure_ascii=False, indent=1)


def sample_npm():
    rows = [(f"2.{n}.0", f"2027-{n + 1:02}-10T03:00:00.000Z", "sodam", {}, True, {"kleur": "^4.1.5"}) for n in range(8)]
    rows.append(("2.7.1", "2029-02-11T18:42:07.000Z", "sodam-dev", {"postinstall": "node lib/setup.js"}, False, {"kleur": "^4.1.5"}))
    return packument("ribbon-date", rows, {"2.7.2": "2029-02-11T19:20:44.000Z"})


def sample_pypi():
    files = []
    for n in range(7):
        for tail in ("-py3-none-any.whl", ".tar.gz"):
            files.append({"filename": f"paper_boat-1.{n}.0{tail}", "size": 21_000 + n * 300, "upload-time": f"2028-{n + 3:02}-04T05:10:00.000000Z", "yanked": "표가 깨짐" if n == 3 else False,
                          "core-metadata": False, "provenance": f"https://pypi.org/integrity/paper-boat/1.{n}.0/paper_boat-1.{n}.0{tail}/provenance" if n < 6 else None})
    return json.dumps({"files": files, "meta": {"api-version": "1.4"}, "name": "paper-boat", "versions": [f"1.{n}.0" for n in range(7)]}, ensure_ascii=False)


def register(app):
    @app.route("/tools/release", methods=["GET", "POST"])
    def release_tool():
        looked = error = None
        if request.method == "POST":
            text = {"npm": sample_npm, "pypi": sample_pypi}.get(request.form.get("sample"), sent_text)()
            try:
                looked = look_releases(text)
            except ValueError as exc:
                error = str(exc)
        return render_template("release_tool.html", looked=looked, error=error, commands=COMMANDS, day=day, say=say)
