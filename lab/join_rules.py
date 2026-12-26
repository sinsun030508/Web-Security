"""바탕 폴더와 이름을 합치면 언어마다 어느 파일을 가리키는지 글로만 셈한다. 파일은 열지 않는다.

파이썬은 진짜 posixpath와 ntpath에 묻고, 나머지는 뜻을 옮겼다. 심볼릭 링크는 알 수 없다.
"""

import ntpath
import posixpath
import re

HOME = "(홈 폴더)"
SLASHES = re.compile(r"/+")
DRIVE = re.compile(r"[A-Za-z]:")


def tidy(path):
    """리눅스가 여는 자리. `.`과 `..`, 겹친 `/`를 정리한다."""
    out = []
    for part in path.split("/"):
        if part == "..":
            out = out[:-1]
        elif part not in ("", "."):
            out.append(part)
    return "/" + "/".join(out)


def python_join(base, name):
    return posixpath.join(base, name)


def glue(base, name):
    return base + "/" + name


def node_join(base, name):
    if not name:
        return tidy(base)
    path = tidy(base + "/" + name)
    return path + "/" if name.endswith("/") and path != "/" else path


def over(base, name):
    """이름이 `/`로 시작하면 바탕을 버리고 정리까지 한다."""
    return tidy(posixpath.join(base, name))


def always_in(base, name):
    return tidy(base + "/" + name)


def ruby_join(base, name):
    if not name:
        return base.rstrip("/") + "/"
    return base.rstrip("/") + ("" if name.startswith("/") else "/") + name


def ruby_expand(base, name):
    if m := re.match(r"~([^/]*)", name):
        if m[1]:
            return None  # `~root`는 그 사용자의 홈이다. 서버에 그런 사용자가 있는지 알 수 없다
        return HOME + ("" if (rest := tidy(name[1:])) == "/" else rest) if ".." not in name.split("/") else None
    return over(base, name)


def win_python(base, name):
    return ntpath.join(base, name)


def win_tidy(path):
    """윈도우가 여는 자리"""
    return ntpath.normpath(path)


def win_node_join(base, name):
    if not name:
        return win_tidy(base)
    path = win_tidy(base + "\\" + re.sub(r"^[\\/]+", "", name))
    return path + "\\" if name[-1] in "\\/" and not path.endswith("\\") else path


def win_node_resolve(base, name):
    if DRIVE.match(name) and name[:2].lower() != base[:2].lower() and name[2:3] not in ("\\", "/"):
        return None  # 그 드라이브에서 마지막에 있던 폴더에 달렸다
    if re.match(r"[\\/]{2}", name):
        return None
    if DRIVE.match(name) and name[2:3] not in ("\\", "/"):
        base, name = name[:2] + base[2:], name[2:]
    return win_tidy(ntpath.join(base, name))


def is_local(name):
    """Go의 filepath.IsLocal(리눅스)"""
    if not name or name.startswith("/"):
        return False
    depth = 0
    for part in name.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return False
        elif part not in ("", "."):
            depth += 1
    return True


LINUX = [
    ("Python", "os.path.join(base, name)", python_join), ("Python", "Path(base) / name", python_join), ("JavaScript", "path.join(base, name)", node_join), ("JavaScript", "path.resolve(base, name)", over), ("PHP", '$base . "/" . $name', glue),
    ("Go", "filepath.Join(base, name)", always_in), ("Java", "Path.of(base).resolve(name).normalize()", over), ("Ruby", "File.join(base, name)", ruby_join), ("Ruby", "File.expand_path(name, base)", ruby_expand),
]
WINDOWS = [("Python", "os.path.join(base, name)", win_python), ("JavaScript", "path.join(base, name)", win_node_join), ("JavaScript", "path.resolve(base, name)", win_node_resolve)]


def inside(base, path, windows=False):
    """path가 가리키는 자리가 base 안인지. 바탕 폴더 자신도 안으로 본다."""
    if windows:
        a, b = ntpath.normcase(win_tidy(base)).rstrip("\\"), ntpath.normcase(win_tidy(path)).rstrip("\\")
        return a == b or b.startswith(a + "\\")
    a, b = tidy(base).rstrip("/"), tidy(path).rstrip("/")
    return a == b or b.startswith(a + "/")


def final(path, windows=False):
    return win_tidy(path) if windows else path if path.startswith(HOME) else tidy(path)
