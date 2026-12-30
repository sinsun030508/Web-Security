"""커널 설정과 임시 폴더 살펴보기(/tools/sysctl)."""

import pytest

from lab.app import create_app
from lab.sysctl_tool import SAMPLES, is_fstab, is_sysctl, look_sysctl


def titles(text):
    return [f.title for f in look_sysctl(text).findings]


def test_weak_sample_flags_known_values():
    found = titles(SAMPLES["weak"][1])
    assert "kernel.randomize_va_space = 0" in found
    assert "kernel.yama.ptrace_scope = 0" in found
    assert "fs.protected_symlinks = 0" in found
    assert "net.ipv4.conf.all.accept_redirects = 1" in found
    assert "/tmp에 실행 막기 옵션이 빠짐" in found


def test_good_sample_is_quiet():
    assert titles(SAMPLES["good"][1]) == []


def test_comments_and_spacing_are_read():
    assert titles("# kernel.randomize_va_space = 0\nkernel.yama.ptrace_scope = 1\n") == []
    assert "kernel.randomize_va_space = 0" in titles("kernel.randomize_va_space=0  # 끔\n")
    assert "kernel.randomize_va_space = 0" in titles("kernel.randomize_va_space = 0 ; 끔\n")


def test_later_line_wins():
    assert titles("kernel.randomize_va_space = 0\nkernel.randomize_va_space = 2\n") == []


def test_fstab_temp_dirs():
    assert "/var/tmp에 실행 막기 옵션이 빠짐" in titles("/dev/sdb1 /var/tmp ext4 defaults,noexec 0 2\n")
    assert titles("tmpfs /dev/shm tmpfs defaults,noexec,nosuid 0 0\n") == []


def test_not_sysctl_is_refused():
    with pytest.raises(ValueError):
        look_sysctl("user_pref(\"a\", 1);\n")
    assert not is_sysctl("hello = world\n")
    assert not is_fstab("nothing here\n")


def test_empty_is_refused():
    with pytest.raises(ValueError):
        look_sysctl("   ")


def test_screen():
    app = create_app(progress_path=None)
    app.config["TESTING"] = True
    with app.test_client() as client:
        client.get("/tools/sysctl")
        with client.session_transaction() as session:
            token = session["csrf_token"]
        page = client.post("/tools/sysctl", data={"csrf_token": token, "sample": "weak"}).text
        assert "kernel.randomize_va_space = 0" in page
