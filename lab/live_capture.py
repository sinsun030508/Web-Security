"""Wireshark에 들어 있는 dumpcap으로 실습 사이트의 통신을 잠깐 캡처한다.

내 컴퓨터 안(루프백)에서 실습 사이트 포트로 오간 패킷만 잡는다. 다른 프로그램이나
네트워크의 통신은 잡지 않으며, 임시 파일은 읽은 뒤 바로 지운다.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from lab.pcap_reader import CaptureError

MAX_SECONDS = 120
MAX_KB = 20_000
# Windows에서 서버가 dumpcap을 켤 때 검은 창이 뜨지 않게 한다.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def find_dumpcap() -> str | None:
    found = shutil.which("dumpcap")
    if found:
        return found
    places = [Path(os.environ[name], "Wireshark", "dumpcap.exe")
              for name in ("ProgramFiles", "ProgramFiles(x86)") if name in os.environ]
    places.append(Path("/Applications/Wireshark.app/Contents/MacOS/dumpcap"))
    return next((str(p) for p in places if p.is_file()), None)


def run(command, timeout):
    try:
        done = subprocess.run(command, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CaptureError(f"dumpcap을 실행하지 못했습니다: {exc}") from exc
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def loopback_number(listing: str) -> str | None:
    """`dumpcap -D` 목록에서 루프백 장치의 번호를 찾는다."""
    for line in listing.splitlines():
        number, dot, name = line.partition(". ")
        if dot and number.strip().isdigit() and "loopback" in name.lower():
            return number.strip()
    return None


def capture_loopback(seconds: int, port: int) -> bytes:
    if not 1 <= seconds <= MAX_SECONDS:
        raise CaptureError(f"캡처 시간은 1초에서 {MAX_SECONDS}초 사이여야 합니다.")
    if not 1 <= port <= 65535:
        raise CaptureError("포트 번호가 올바르지 않습니다.")
    dumpcap = find_dumpcap()
    if not dumpcap:
        raise CaptureError("Wireshark를 찾지 못했습니다. 설치한 뒤 다시 해 주세요.")
    _code, listing, error = run([dumpcap, "-D"], 15)
    device = loopback_number(listing)
    if not device:
        raise CaptureError("루프백 캡처 장치가 없습니다. Windows에서는 Npcap을, 다른 운영체제에서는 "
                           "캡처 권한을 확인해 주세요. " + error.strip()[:200])
    with tempfile.TemporaryDirectory(prefix="websec-") as folder:
        path = Path(folder, "live.pcapng")
        code, _out, error = run(
            [dumpcap, "-q", "-i", device, "-f", f"tcp port {port}",
             "-a", f"duration:{seconds}", "-a", f"filesize:{MAX_KB}", "-w", str(path)], seconds + 30)
        if code or not path.is_file():
            raise CaptureError("캡처하지 못했습니다. " + error.strip()[-300:])
        return path.read_bytes()
