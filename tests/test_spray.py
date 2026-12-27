import pytest

from lab.app_log import look_app
from lab.code_base import HELP
from lab.code_check import check_code
from lab.login_log import look_logins, windows_csv

SPRAY, HIT = "비밀번호 하나를 여러 계정에 넣어 봄", "여러 계정에 넣어 본 비밀번호가 맞은 것으로 보임"
THIEF = "203.0.113.58"


def look(rows):
    return look_app("\n".join(f"2029-01-20T{s // 3600:02}:{s // 60 % 60:02}:{s % 60:02}Z what=login user='{who}' ok={ok} ip={ip}" for s, who, ok, ip in rows))


def titles(rows):
    return {f.title: f.severity for f in look(rows).findings}


def spray(n, every=17, hits=()):
    return [(60 + i * every, f"m{i}", i in hits, THIEF) for i in range(n)]


def test_one_try_each():
    assert titles(spray(12)) == {SPRAY: "중간"} and SPRAY not in titles(spray(7))
    assert titles(spray(14, 1800)) == {SPRAY: "중간"}  # 삼십 분에 하나씩 천천히


def test_hits_and_own_account():
    looked = look([(1, "me", True, THIEF), *spray(14, hits=(3, 7))])
    hit = [f for f in looked.findings if f.title == HIT]
    assert [f.where[-2:] for f in hit] == ["m3", "m7"] and hit[0].severity == "높음"
    assert any("들어온 계정: me" in row for f in looked.findings if f.title == SPRAY for row in f.evidence)


def test_office_is_quiet():
    rows = []
    for i in range(60):
        rows += [(i * 20, f"w{i}", False, "198.51.100.7")] * (i % 3 == 0) + [(i * 20 + 5, f"w{i}", i % 12 != 1, "198.51.100.7")]
    assert titles(rows) == {}


def test_one_account_many_times_is_not_spray():
    assert set(titles([(i, "kim", False, THIEF) for i in range(20)])) == {"비밀번호 대입"}


def test_unknown_names_are_only_guessing():
    rows = [f"Jan 20 21:00:{i:02} web1 sshd[{i + 1}]: Failed password for invalid user bot{'abcdefghijklmno'[i]} from {THIEF} port 4000 ssh2" for i in range(12)]
    assert {f.title for f in look_logins("\n".join(rows)).findings} == {"비밀번호 대입"}


def test_kerberos():
    """도메인 컨트롤러의 4768(표를 줌)과 4771(비밀번호가 틀림). 모양은 공개된 기록에서 확인했다."""
    home = "::ffff:10.0.1.15"
    rows = [(f"2029-01-20T09:00:{i:02}", 4771, f"m{i}", "", home, "", "0x18", "", "") for i in range(12)]
    rows += [("2029-01-20T09:00:30", 4768, "sun", "", home, "", "0x0", "", ""), ("2029-01-20T09:00:31", 4768, "PC7$", "", home, "", "0x0", "", ""), ("2029-01-20T09:00:32", 4768, "m1", "", "::1", "", "0x0", "", ""), ("2029-01-20T09:00:33", 4768, "m2", "", home, "", "0xe", "", "")]
    looked = look_logins(windows_csv(rows))
    assert {f.title: f.actor for f in looked.findings} == {HIT: "10.0.1.15", SPRAY: "10.0.1.15"} and dict(looked.counts if hasattr(looked, "counts") else {}) in ({}, {"틀린 로그인": 12, "성공한 로그인": 1})


def lines(code, lang, key="samefirst"):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == key]


@pytest.mark.parametrize("lang, code", [
    ("python", 'user.set_password("sunny-day-1")'), ("python", 'user = User(name=n, password=os.environ["FIRST_PASSWORD_HASH"])'), ("python", "add_member(number=n, password=settings.FIRST_PASSWORD)"), ("js", "const h = await bcrypt.hash('sunny-day-1', 12);"),
    ("js", "const u = await User.create({ name, password: process.env.DEFAULT_PASSWORD });"), ("php", "<?php $u->password = Hash::make('sunny-day-1');"), ("java", "u.setPassword(passwordEncoder.encode(INITIAL_PASSWORD));"), ("kotlin", 'u.password = encoder.encode("sunny-day-1")'),
    ("cs", 'await users.CreateAsync(user, "Sunny-day-1");'), ("ruby", 'BCrypt::Password.create(ENV["DEFAULT_PASSWORD"])'), ("go", 'h, _ := bcrypt.GenerateFromPassword([]byte("sunny-day-1"), 12)'), ("go", "h, _ := bcrypt.GenerateFromPassword([]byte(cfg.DefaultPassword), 12)"), ("rust", 'let s = bcrypt::hash("sunny-day-1", 12)?;'),
])
def test_same_first_password(lang, code):
    found = check_code(code, lang=lang)
    assert lines(code, lang) == [1] and all("sunny-day-1" not in str(i) and "Sunny-day-1" not in str(i) for i in found.issues)


@pytest.mark.parametrize("lang, code", [
    ("python", 'keyring.set_password("app", name, value)'), ("python", "DUMMY = bcrypt.hashpw(b'dummy-value', salt)"), ("python", "db = connect(user='a', password=DEFAULT_PASSWORD)"), ("python", "# user.set_password('sunny-day-1')"), ("js", "await bcrypt.hash(defaultPassword, 12);"),
    ("java", 'String s = URLEncoder.encode("sunny-day-1", "UTF-8");'), ("php", "<?php class UserFactory extends Factory { function definition() { return ['password' => Hash::make('password')]; } }"), *HELP["samefirst"][4].items(),
])
def test_different_for_each(lang, code):
    assert lines(code, lang) == []


MERGE = """function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object") {
      target[key] = merge(target[key] ?? {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
merge(settings, req.body);
"""


def test_own_merge():
    assert lines(MERGE, "js", "proto") == [4]
    assert lines(MERGE.replace("in source) {\n", "in source) {\n    if (key === '__proto__' || key === 'constructor') continue;\n"), "js", "proto") == []
    assert lines(MERGE.replace("in source) {\n", "in source) {\n    if (!Object.hasOwn(target, key)) continue;\n"), "js", "proto") == []
    assert lines(MERGE.replace("merge(target[key] ?? {}, source[key])", "merge({}, source[key])"), "js", "proto") == []
    assert lines("function same(a, b) {\n  for (const k in a) if (!same(a[k], b[k])) return false;\n  return true;\n}\n", "js", "proto") == []
