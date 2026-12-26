"""사고 조사 연습의 마흔여덟 번째 사건: 인턴이 자기 로그인 증명 앞에 이사의 이름을 적은 가짜를 끼워 넣고 월급 명세를 보았다(SAML 서명 바꿔치기)."""

from lab.app_log import app_line
from lab.sso_tool import assertion, response

DESK, BOSS, DIRECTOR, INTERN = "192.168.4.37", "192.168.4.11", "sora@corp.example", "junho@corp.example"
SAML = response(assertion("_a90c1", DIRECTOR, "hr-admin"), "  <samlp:Extensions>\n" + assertion("_4be27", INTERN, "staff", "_4be27") + "\n  </samlp:Extensions>")


def _app():
    rows = []
    for day in ("09", "10", "11"):
        rows += [app_line(f"2028-02-{day} 09:1{n}:20", ("login", "view", "view", "view")[n], "sora", ("", "notice", f"payslip-{int(day) * 3}", "vacation")[n], ip=BOSS) for n in range(4)]
        rows += [app_line(f"2028-02-{day} 10:0{n}:41", ("login", "view")[n], "junho", ("", "payslip-88")[n], ip=DESK) for n in range(2)]
    rows += [app_line("2028-02-14 13:58:02", "login", "junho", ip=DESK), app_line("2028-02-14 13:59:10", "view", "junho", "payslip-88", ip=DESK), app_line("2028-02-14 14:21:09", "login", "sora", ip=DESK)]
    rows += [app_line(f"2028-02-14 14:{22 + n // 12}:{n % 12 * 5:02d}", "view", "sora", f"payslip-{n + 1}", ip=DESK) for n in range(64)]
    rows.append(app_line("2028-02-14 14:29:30", "export", "sora", "salary-2028", ip=DESK))
    return "\n".join(rows) + "\n"


APP = _app()
IDP = f"""\
사내 로그인 서버의 기록 (2028-02-14, 한국 시각)

08:52:14  sora@corp.example    로그인 성공  비밀번호 + 휴대폰 확인   {BOSS}
08:52:31  sora@corp.example    증명 발급    메일
13:57:50  junho@corp.example   로그인 성공  비밀번호 + 휴대폰 확인   {DESK}
13:58:01  junho@corp.example   증명 발급    인사 사이트
14:21:08  junho@corp.example   증명 발급    인사 사이트

sora@corp.example은 13시부터 15시까지 바깥 회의에 있었고, 노트북은 꺼져 있었습니다.
"""
CODE = """\
 1  def acs():
 2      xml = base64.b64decode(request.form["SAMLResponse"])
 3      root = etree.fromstring(xml, parser=etree.XMLParser(resolve_entities=False, no_network=True))
 4      signature = root.find(".//{http://www.w3.org/2000/09/xmldsig#}Signature")
 5      if signature is None or not verify(signature, IDP_CERT):
 6          abort(403)
 7      proof = root.find(".//{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
 8      if expired(proof) or audience(proof) != ENTITY_ID:
 9          abort(403)
10      name = proof.findtext(".//{urn:oasis:names:tc:SAML:2.0:assertion}NameID")
11      session["user"] = name.split("@")[0]
12      return redirect("/")
"""
CLUES = [
    ("단서 1. 인사 사이트의 기록", f"시각은 한국 시각입니다. {BOSS}은 인사 이사 소라의 자리, {DESK}은 인턴 준호의 자리입니다.", APP, "app_log"),
    ("단서 2. 사내 로그인 서버의 기록", "사내 사이트는 모두 이 서버에서 로그인하고, 서버가 누구인지 적은 증명(SAML)을 발급합니다.", IDP, ""),
    ("단서 3. 14시 21분에 받은 SAML 응답", "인사 사이트가 문제를 찾으려고 남겨 둔 것입니다. 시각은 세계 표준시라 아홉 시간을 더하면 한국 시각입니다. 서명의 값은 줄였습니다.", SAML, "sso_tool"),
    ("단서 4. 인사 사이트에서 증명을 받는 코드", "라이브러리를 쓰지 않고 직접 만들었습니다. `verify`는 서명이 가리킨 요소와 서명을 올바르게 확인합니다.", CODE, ""),
]
QUESTIONS = [
    ("14시 21분에 소라의 이름으로 들어온 주소는?", [DESK], "단서 1에서 14:21:09의 `login`을 보세요.", "소라는 늘 192.168.4.11에서 들어왔고, 그 시각에는 회의에 있었습니다."),
    ("그때 로그인 서버가 증명을 발급해 준 사람은? (아이디나 메일 주소)", [INTERN, "junho", "준호"], "단서 2에서 14:21:08의 줄을 보세요.", "비밀번호나 휴대폰 확인이 뚫린 것이 아닙니다. 로그인 서버는 준호에게 준호의 증명을 주었습니다."),
    ("응답에 든 로그인 증명(Assertion)은 모두 몇 개인가요?", ["2", "2개", "두 개"], "단서 3에서 `<saml:Assertion`을 세세요.", "정상적인 응답에는 하나만 있습니다."),
    ("서명이 지키는 증명의 번호(ID)는?", ["_4be27", "4be27"], "`ds:Reference`의 `URI`를 보세요.", "준호의 진짜 증명입니다. 서명이 살아 있게 하려고 한 글자도 고치지 않고 `Extensions` 안으로 옮겨 두었습니다."),
    ("소라의 이름이 적힌 증명의 번호(ID)는?", ["_a90c1", "a90c1"], "서명이 없는 쪽입니다.", "준호가 자기 증명을 베껴 이름과 `role`만 바꾼 가짜입니다."),
    ("가짜 증명을 고르게 만든 코드는 몇 행인가요?", ["7", "7행"], "서명을 확인한 요소와 이름을 읽는 요소가 같은지 보세요.", "5행은 문서 어딘가의 서명이 맞는지 보고, 7행은 문서의 첫 번째 증명을 고릅니다. 둘이 같은 것이라는 보장이 없습니다. 8행의 기한과 받는 앱도 가짜에 그대로 베껴 적으면 그만입니다."),
    ("소라의 이름으로 열어 본 월급 명세는 몇 개인가요? (14시 22분부터)", ["64", "64개"], "단서 1에서 그 주소의 `payslip-`을 세세요.", "마지막에는 `salary-2028`을 통째로 내려받았습니다."),
]
STORY = [("2월 14일 13:58", "준호가 자기 계정으로 인사 사이트에 들어가며, 브라우저가 보내는 증명의 모양을 봅니다."), ("14:21", "다시 로그인하면서 자기 증명을 `Extensions` 안으로 옮기고, 앞자리에 소라의 이름을 적은 가짜를 넣어 보냅니다."), ("14:21:09", "인사 사이트가 서명은 준호의 증명에서 확인하고, 이름은 가짜에서 읽어 소라로 로그인시킵니다."),
         ("14:22", "월급 명세 64개를 차례로 엽니다."), ("14:29", "올해의 급여 파일을 내려받습니다."), ("2월 15일 아침", "소라가 자기가 열지 않은 명세의 열람 알림을 봅니다.")]
TODO = ["인사 사이트의 SAML 로그인을 잠시 끄고, 살아 있는 로그인을 모두 끊습니다.", "남겨 둔 응답 가운데 증명이 둘 이상인 것을 찾아 다른 날에도 있었는지 봅니다.", "직접 만든 코드를 버리고 관리되는 SAML 라이브러리를 씁니다. 서명을 확인한 바로 그 요소에서만 이름을 읽고, 증명이 하나가 아니면 거절합니다.",
        "이름을 바꾼 응답, 서명을 뺀 응답, 증명을 두 개 넣은 응답을 보내 모두 거절하는지 시험을 만들어 둡니다.", "로그인할 때 남기는 기록에 증명의 번호를 함께 적어, 로그인 서버의 기록과 날마다 견줍니다.", "새어 나간 급여 자료의 범위를 확인하고, 개인정보를 맡은 사람과 알릴 곳을 정합니다."]
