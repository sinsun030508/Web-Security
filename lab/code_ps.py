"""PowerShell 스크립트(.ps1, .psm1) 검사. 실행하지 않고 글자로만 읽는다.

수상한 명령 하나를 풀어 보는 일은 command_tool.py가 하고, 여기서는 직접 만든 스크립트에서 빈틈을 찾는다.
"""

import re
from bisect import bisect_right

from lab.code_base import PASSWORD_WORD, PLACEHOLDER, Problems, is_secret
from lab.code_laravel import pairs
from lab.code_other import blank

# 주석과 문자열. 큰따옴표 안의 "$( )"는 따옴표가 번갈아 나오므로 그대로 두어도 짝이 맞는다.
TOKEN = re.compile(r"<#(?:(?!#>).)*(?:#>|\Z)|(?<![\w`$-])#[^\n]*|@\"[ \t]*\n(?:(?!\n\"@).)*(?:\n\"@|\Z)|@'[ \t]*\n(?:(?!\n'@).)*(?:\n'@|\Z)|\"(?:`.|\"\"|[^\"`])*(?:\"|\Z)|'(?:''|[^'])*(?:'|\Z)", re.S)
FUNCTION = re.compile(r"\b(?:function|filter)[ \t]+[\w:-]+[ \t]*(?:\([^(){}]{0,500}\)[ \t]*)?\s*\{", re.I)
PARAM = re.compile(r"\bparam\s*\(", re.I)
DECLARED = re.compile(r"\$(\w+)\s*(?=[,)=\n]|\Z)")
LIMITED = re.compile(r"\[Validate(?:Set|Pattern)\s*\([^\n]{0,500}?\)\s*\][^$]{0,200}\$(\w+)|\[(?:int\d*|long|double|decimal|bool|switch|guid|datetime|ipaddress|uint\d*|System\.\w+\.IPAddress)\]\s*\$(\w+)", re.I)
ASSIGN = re.compile(r"\$(?:(?:script|global|local|env):)?(\w+)\s*(?:\+)?=(?!=)[ \t]*([^\n]{1,3000})", re.I)
NAMED = re.compile(r"(?<!`)\$\{?(?:(?:script|global|local):)?(\w+)", re.I)
OUTSIDE = re.compile(r"\$(?:Request\.(?:Query|Body|Params|RawBody|Headers|QueryString|Url)|WebhookData\b|WebEvent\.(?:Query|Data|Parameters)|\w*context\.Request\.(?:QueryString|Url|RawUrl))|\bRead-Host\b", re.I)
DOWNLOAD = re.compile(r"\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData)\b", re.I)
IEX = re.compile(r"(?:^|(?<=[\s;|{(&=]))(?:Invoke-Expression|iex)\b([^\n]{0,2000})", re.I | re.M)
BLOCK = re.compile(r"\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create\s*\(([^\n]{1,2000})", re.I)
OTHER_SHELL = re.compile(r"(?:^|(?<=[\s;&|{(]))(?:cmd(?:\.exe)?[ \t]+/[ck]|powershell(?:\.exe)?[ \t][^\n\"']{0,200}-c(?:ommand)?)[ \t]+(\"[^\n]{1,2000})", re.I | re.M)
QUERY = re.compile(r"(?:-Query[ \t]+|\bCommandText[ \t]*=[ \t]*|(?:Sql|OleDb|Odbc)Command\s*\(?\s*|(?:Sql|OleDb|Odbc)(?:Data)?Adapter\s*\(?\s*)(@?\"[^;]{1,5000}|\$\w+)", re.I)
COMPARED = re.compile(r"(?:[=<>]|\blike\b|\bin\b\s*\(|\bvalues\b[^;]{0,300}?[(,])\s*N?'?%?\$[({]?\w", re.I)
SQL = re.compile(r"\b(?:select|insert\s+into|update|delete\s+from|exec)\b", re.I)
NO_TLS = re.compile(r"ServerCertificateValidationCallback\s*\+?=\s*(?:\[[\w.]+\]\s*)?\{\s*(?:return\s+)?\$true\s*;?\s*\}|\bTrustAllCertsPolicy\b(?=\s*$)|-SkipCertificateCheck\b(?!:\s*\$(?!true))|-SkipC(?:A|N)Check\b", re.I | re.M)
SECURE = re.compile(r"\bConvertTo-SecureString\b(?=[^\n]{0,500}-AsPlainText)[ \t]+(?:-(?:String|AsPlainText|Force)[ \t]+){0,3}(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}')", re.I)
GIVEN = re.compile(r"[ \t]-(\w*(?:Password|Secret|ApiKey|Token))[ \t]+(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}')", re.I)
EVERYONE = re.compile(r"\bicacls(?:\.exe)?\b[^\n]{0,300}(?<![\w-])(?:Everyone|\*S-1-1-0|(?:BUILTIN\\)?Users|Authenticated Users)['\"]?:?['\"]?(?:\([A-Z]{1,3}\)){0,4}\(?[FMW]\)?|FileSystemAccessRule\s*\(?\s*['\"](?:Everyone|BUILTIN\\Users)['\"]\s*,\s*['\"](?:FullControl|Modify|Write)|-(?:FullAccess|ChangeAccess)[ \t]+['\"]?Everyone\b", re.I)
POLICY = re.compile(r"\bSet-ExecutionPolicy\b[^\n;|]{0,200}\b(?:Bypass|Unrestricted)\b", re.I)
DEFENSE = re.compile(r"\bSet-MpPreference\b[^\n]{0,300}-Disable\w+[ \t:]+(?:\$true|1)\b|\bAdd-MpPreference\b[^\n]{0,300}-Exclusion(?:Path[ \t]+['\"]?[A-Z]:\\?['\"]?(?=\s|$)|Extension[ \t]+['\"]?\.?(?:exe|ps1|dll)\b)|\bSet-NetFirewallProfile\b[^\n]{0,200}-Enabled[ \t:]+['\"]?\$?False\b|\bnetsh[ \t]+advfirewall[ \t]+set[ \t]+\w+[ \t]+state[ \t]+off\b|-EnableSMB1Protocol[ \t:]+\$true|-FeatureName[ \t]+['\"]?SMB1Protocol\b(?=[^\n]{0,50}$)", re.I | re.M)
# 사내망에서 로그인을 가로채기 쉽게 되돌리는 설정: 서명 끄기, 옛 NTLM, 이름을 옆 컴퓨터에 묻기, 비밀번호를 메모리에 두기, 관리자 확인 창 끄기
LOOSER = re.compile(r"-(?:RequireSecuritySignature|EnableSecuritySignature|EncryptData|RejectUnencryptedAccess)[ \t:]+\$false\b|-EnableInsecureGuestLogons[ \t:]+\$true\b"
                    r"|\b(?:Set|New)-ItemProperty\b[^\n]{0,300}?(?:\bLmCompatibilityLevel\b(?=['\"]?(?:[ \t]+-(?:Value|PropertyType|Type|Force)\b(?:[ \t]+DWord\b)?){0,3}[ \t]+['\"]?[0-2]\b)"
                    r"|\b(?:EnableMulticast|UseLogonCredential|LocalAccountTokenFilterPolicy|AllowInsecureGuestAuth)\b(?=['\"]?(?:[ \t]+-(?:Value|PropertyType|Type|Force)\b(?:[ \t]+DWord\b)?){0,3}[ \t]+['\"]?1\b)"
                    r"|\b(?:EnableLUA|RunAsPPL|RequireSecuritySignature)\b(?=['\"]?(?:[ \t]+-(?:Value|PropertyType|Type|Force)\b(?:[ \t]+DWord\b)?){0,3}[ \t]+['\"]?0\b))", re.I)
REMOTE = re.compile(r"\bAllowUnencrypted\b['\"]?[^\n]{0,60}\btrue\b|\bTrustedHosts\b[^\n]{0,60}['\"]\*['\"]", re.I)
PLAIN = re.compile(r"\b(?:iwr|Invoke-WebRequest|Start-BitsTransfer|DownloadFile)\b[^\n]{0,300}?['\"]?(http://(?!localhost|127\.|10\.|192\.168\.)[^\s'\"]{3,300}\.(?:exe|msi|ps1|zip|dll|cab|msu|bat|cmd))\b", re.I)
WEAK = re.compile(r"\b(?:MD5|SHA1|SHA256|SHA512)\w*(?:\]::|\.)Create\(\)|(?:MD5|SHA1|SHA256|SHA512)CryptoServiceProvider", re.I)
RANDOM = re.compile(r"\$\w*(?:password|passwd|pwd|secret|apikey)\w*\s*=[^\n]{0,300}\b(?:Get-Random\b|System\.Random\b|GeneratePassword)", re.I)
LOOKS = re.compile(r"^[ \t]*(?:\[CmdletBinding\s*\(|#Requires[ \t]+-|(?:function|filter)[ \t]+(?:[\w]+:)?[A-Z]\w+-[A-Z]\w+|\$\w+[ \t]*=[ \t]*(?:\[[\w.]+\])?\(?(?:Get|New|Import|ConvertTo|ConvertFrom|Invoke|Read|Join|Test|Select|Start)-[A-Z]\w+|(?:Set|New|Get|Import|Install|Invoke|Write|Remove|Add|Start|Stop|Enable|Disable|Copy|Register|Connect)-[A-Z]\w+(?:[ \t]+(?:-\w+|[\"'$]|[A-Z]\w*)|[ \t]*$|[ \t]*\|)|Param[ \t]*\([ \t]*$)", re.M)
GOOD = {
    "cmdi": "$allowed = @{ start = { Start-Service shop }; stop = { Stop-Service shop } }\n& $allowed[$Action]  # 글을 명령으로 만들지 않고, 정해 둔 것 가운데서 고른다",
    "shell": "& ping.exe -n 1 $Name  # 인자를 따로 넘기면 하나의 값으로만 간다",
    "sqli": "# Invoke-Sqlcmd의 -Variable도 글자를 끼워 넣을 뿐이라 막지 못한다\n$command.CommandText = 'SELECT * FROM users WHERE name = @name'\n[void]$command.Parameters.AddWithValue('@name', $Name)",
    "pipeshell": "Invoke-WebRequest https://example.com/install.ps1 -OutFile install.ps1\nif ((Get-FileHash install.ps1).Hash -ne '<확인한 SHA-256>') { throw '내용이 다릅니다' }\n./install.ps1",
    "tls": "Invoke-RestMethod https://intra.example/  # 확인을 끄지 않는다\nImport-Certificate company-ca.cer -CertStoreLocation Cert:\\LocalMachine\\Root  # 사설 인증서는 등록해서 쓴다",
    "secret": "$credential = Get-Secret -Name shop-db  # SecretManagement 모듈의 보관함에서 꺼낸다",
    "openmode": "icacls C:\\shop\\uploads /grant 'IIS AppPool\\shop:(OI)(CI)M'  # 앱을 돌리는 계정에만 준다",
    "execpolicy": "Set-ExecutionPolicy RemoteSigned -Scope CurrentUser  # 이번 창에서만 필요하면 -Scope Process",
    "defense": "Add-MpPreference -ExclusionPath 'C:\\shop\\cache'  # 꼭 필요한 폴더 하나만 뺀다",
    "looser": "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force\nSet-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' LmCompatibilityLevel 5 -Type DWord  # NTLMv2만 받는다",
    "remoting": "Enter-PSSession -ComputerName web1.corp.example -UseSSL",
    "plainget": "Invoke-WebRequest https://files.example/tool.zip -OutFile tool.zip\n(Get-FileHash tool.zip).Hash -eq '<확인한 SHA-256>'",
    "storage": "$hash = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($Password, $salt, 600000, 'SHA256', 32)  # PowerShell 7",
    "token": "$bytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)  # PowerShell 7\n$token = [Convert]::ToHexString($bytes)",
}


class PowerShell:
    def __init__(self, text, out):
        self.out = out
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.whole = TOKEN.sub(lambda m: blank(m[0]) if m[0][0] in "<#" else m[0], text)
        self.bare = TOKEN.sub(lambda m: blank(m[0]), text)
        ends = pairs(self.bare)
        self.given, self.limited = set(), {(a or b).lower() for a, b in LIMITED.findall(self.whole)}
        for m in PARAM.finditer(self.bare):
            self.given |= {n.lower() for n in DECLARED.findall(self.bare[m.end():ends.get(m.end() - 1, m.end())])}
        for m in FUNCTION.finditer(self.bare):
            if "(" in m[0]:
                self.given |= {n.lower() for n in DECLARED.findall(m[0])}
        self.given -= self.limited
        self.hot, self.warm = set(), set()
        rows = [(m[1].lower(), m[2]) for m in ASSIGN.finditer(self.whole)]
        self.values = {}
        for name, value in rows:
            if len(self.values.get(name, "")) < 5000:
                self.values[name] = f"{self.values.get(name, '')} {value}"
        for _ in range(3):
            for name, value in rows:
                if name in self.limited or re.search(r"\[(?:int\d*|guid|ipaddress)\]|-replace\b|-match\b|-as\b|Get-Item|Test-Path|\bJoin-Path\b|-split\b", value, re.I):
                    continue
                level = self.level(value)
                if level and "\"" in value or level == 2:
                    (self.hot if level == 2 else self.warm).add(name)
        self.commands()
        self.settings()
        self.secrets()

    def line(self, position):
        return bisect_right(self.starts, position)

    def add(self, key, position, severity, unsure=False, good=""):
        self.out.add(key, self.line(position), severity, unsure, GOOD[good or key])

    def level(self, text):
        """2: 바깥에서 온 값, 1: 부른 쪽이 준 값."""
        if (m := OUTSIDE.search(text)) and not m[0].lower().startswith("read-host"):
            return 2
        names = {n.lower() for n in NAMED.findall(text)}
        return 2 if names & self.hot else int(bool(names & (self.given | self.warm) or m))

    def real(self, m):
        """문자열 안에 적힌 글이 아닌지."""
        return not self.bare[m.start():m.start() + 60].isspace() and self.bare[m.start():m.end()].strip()[:3] == self.whole[m.start():m.end()].strip()[:3]

    def found(self, key, position, level, good=""):
        if level:
            self.add(key, position, "높음" if level == 2 else "중간", level == 1, good)

    def row(self, position):
        end = self.whole.find("\n", position)
        return self.whole[self.starts[self.line(position) - 1]:end if end >= 0 else len(self.whole)][:3000]

    def commands(self):
        for m in IEX.finditer(self.whole):
            if not self.real(m):
                continue
            row = self.row(m.start())
            if DOWNLOAD.search(row):
                self.add("pipeshell", m.start(), "중간")
                continue
            value = m[1].strip()
            if row[:m.start() - self.starts[self.line(m.start()) - 1]].rstrip().endswith("|"):
                value = row[:m.start() - self.starts[self.line(m.start()) - 1]]
            self.found("cmdi", m.start(), self.level(value))
        for pattern, good in ((BLOCK, ""), (OTHER_SHELL, "shell")):
            for m in pattern.finditer(self.whole):
                if self.real(m):
                    self.found("cmdi", m.start(), self.level(m[1]), good)
        for m in QUERY.finditer(self.whole):
            value = m[1]
            if value[0] == "$":
                name = value[1:].lower()
                text = self.values.get(name, "")
            else:
                piece = TOKEN.match(value)
                text = piece[0] + (value[piece.end():].split("\n")[0] if piece else "") if piece else ""
            text = re.sub(r"\$\([^()\n]{0,200}\.Replace\([^()\n]{0,100}\)[^()\n]{0,100}\)", "", text)
            if SQL.search(text) and self.real(m) and not re.search(r"Cim|Wmi|CmObject", self.row(m.start())):
                level = self.level(text)
                # 부른 쪽이 준 값은 표나 열의 이름일 때가 많다. 값의 자리에 넣을 때만 본다.
                self.found("sqli", m.start(1), level if level == 2 or COMPARED.search(text) else 0)

    def settings(self):
        for pattern, key, severity in ((NO_TLS, "tls", "중간"), (EVERYONE, "openmode", "중간"), (POLICY, "execpolicy", "낮음"), (DEFENSE, "defense", "중간"), (LOOSER, "looser", "중간"), (REMOTE, "remoting", "중간"), (PLAIN, "plainget", "중간"), (RANDOM, "token", "중간")):
            for m in pattern.finditer(self.whole):
                row = self.row(m.start())
                if not self.real(m) or key == "tls" and re.search(r"//(?:localhost|127\.)", row) or key == "execpolicy" and re.search(r"-Scope[ \t]+['\"]?Process\b", row, re.I) \
                        or key == "defense" and "SMB1Protocol" in m[0] and not re.search(r"\bEnable-WindowsOptionalFeature|EnableSMB1Protocol", row):
                    continue
                self.add(key, m.start(), severity)
        for m in WEAK.finditer(self.whole):
            near = self.whole[max(0, m.start() - 300):m.end() + 300]
            if any(PASSWORD_WORD.search(n) for n in NAMED.findall(near)):
                self.add("storage", m.start(), "중간")

    def secrets(self):
        def add(value, position):
            value = value.strip("\"'")
            if len(value) >= 4 and "$" not in value and not PLACEHOLDER.match(value) and not re.fullmatch(r"(?i)pass(?:word|w0rd)?|changeme|test\w*|foo\w*|bar|secret|[<{*].*", value):
                self.out.secrets.add(value)
                self.add("secret", position, "높음")
        for m in SECURE.finditer(self.whole):
            if self.real(m):
                add(m[1], m.start())
        for m in GIVEN.finditer(self.whole):
            if self.real(m) and is_secret(m[1], m[2].strip("\"'")):
                add(m[2], m.start())
        for m in re.finditer(r"\$(?:\w+:)?(\w+)\s*=[ \t]*(\"[^\"\n$]{1,300}\"|'[^'\n]{1,300}')[ \t]*(?=[\n,);#]|\Z)", self.whole):
            if self.real(m) and is_secret(m[1], m[2][1:-1]):
                add(m[2], m.start())


def looks_like_ps(text) -> bool:
    return not re.match(r"\s*<[?!a-zA-Z]", text) and bool(LOOKS.search(text))


def check(text) -> Problems:
    out = Problems(text, "ps")
    PowerShell(text, out)
    return out
