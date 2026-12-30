"""설치 스크립트와 도커 파일에서, 꾸러미의 서명을 확인하지 않는 곳(unsignedpkg)과 바깥 저장소의 열쇠를 어디에나 믿게 하는 곳(keyall)을 찾는다."""

import re

LANGS = {"shell", "deploy"}
UNSIGNED = re.compile(r"\bdeb(?:-src)?[ \t]{1,10}\\?\[[^\]\n]{0,200}\btrusted=yes\b[^\]\n]{0,200}\][ \t]{1,10}(?!file:|copy:|cdrom:)"
                      r"|(?<!\S)(?:--allow-unauthenticated|--force-yes|--nogpgcheck|--no-gpg-checks|--allow-insecure-repositories)\b"
                      r"|(?i:\b(?:APT::Get::AllowUnauthenticated|Acquire::AllowInsecureRepositories)[\"' =]{1,5}(?:true|1|yes)\b)"
                      r"|(?<![\w_])gpgcheck[ \t]{0,3}=[ \t]{0,3}(?:0|no|false)\b")
LOCAL_APK = re.compile(r"(?<!\S)--allow-untrusted\b")
FROM_WEB = re.compile(r"(?<![\w/.-])(?:-X|--repository(?:=|[ \t])|https?://)")
KEY_ALL = re.compile(r"\bapt-key[ \t]{1,5}(?:--keyserver[ \t]{1,5}\S{1,100}[ \t]{1,5})?(?:add|adv)\b|(?:>|\btee\b|(?<!\S)-o|--output|--dearmor|\b(?:cp|mv|install|curl|wget|gpg|ADD|COPY)\b)[^\n#|;&]{0,200}/etc/apt/trusted\.gpg(?:\.d/|\b)")
GONE = re.compile(r"\b(?:rm|grep|ls|test|find|if)\b[^\n|;&]{0,200}/etc/apt/trusted\.gpg|\bapt-key[ \t]{1,5}(?:--keyring|del|list)")
SAFE = re.compile(r"\brepo_gpgcheck[ \t]{0,3}=[ \t]{0,3}(?:1|yes|true)\b")


def add_repos(text, out):
    rows = text.split("\n")
    for no, row in enumerate(rows, 1):
        if len(row) > 2000 or row.lstrip().startswith("#"):
            continue
        row = re.split(r"[ \t]#[ \t]", row)[0]
        if m := UNSIGNED.search(row):
            if not (m[0].lower().startswith("gpgcheck") and SAFE.search("\n".join(rows[max(0, no - 8):no + 7]))):
                out.add("unsignedpkg", no, "중간", True)
        elif LOCAL_APK.search(row) and FROM_WEB.search(row):
            out.add("unsignedpkg", no, "중간", True)
        if KEY_ALL.search(row) and not GONE.search(row):
            out.add("keyall", no, "낮음", True)
