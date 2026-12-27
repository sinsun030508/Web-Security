"""사고 조사 연습의 아흔일곱 번째 사건: bcrypt가 72바이트 뒤를 버려서, 주소가 긴 사람은 아무 비밀번호로나 들어갔다."""

TALK = """\
2028-12-29 10:05  국제 자원봉사 연합의 로그인 기록

회원 seohyun.park… (가려 둠)
  12-28 08:41:07  비밀번호 맞음    확인한 곳: 회원 서버
  12-28 19:20:00  (회원 서버 점검 시작)
  12-28 21:13:52  비밀번호 맞음    확인한 곳: 캐시      ← 본인은 비행기 안이었다고 함
  12-28 21:14:30  활동비 받는 계좌 바꿈
  12-28 23:00:00  (회원 서버 점검 끝)

회원 minji@… (가려 둠)
  12-28 08:55:31  비밀번호 맞음    확인한 곳: 회원 서버
  12-28 21:10:18  비밀번호 틀림    확인한 곳: 캐시
  12-28 21:10:40  비밀번호 틀림    확인한 곳: 캐시

로그인을 맡은 도윤
  "캐시에 있는 건 bcrypt 해시라서, 비밀번호를 모르면 맞을 수가 없어요. 21시 13분에
   들어온 사람이 넣은 비밀번호를 시험 서버에서 재현해 봤더니 정말 틀린 비밀번호였어요."
"""
CODE = """\
import bcrypt from "bcrypt";
import { members, cache } from "./stores.js";

const DAY = 60 * 60 * 24;

// 회원 서버가 확인해 준 로그인을 하루 동안 기억한다.
export async function remember(member, password) {
  const line = `${member.office}:${member.id}:${member.email}:${password}`;
  await cache.set(`login:${member.id}`, await bcrypt.hash(line, 10), { EX: DAY });
}

export async function login(member, password) {
  if (await members.isUp()) {
    const ok = await members.check(member.id, password);
    if (ok) await remember(member, password);
    return ok;
  }
  const kept = await cache.get(`login:${member.id}`);
  const line = `${member.office}:${member.id}:${member.email}:${password}`;
  return Boolean(kept) && await bcrypt.compare(line, kept);
}
"""
HEAD_LONG = "seoul:000318:seohyun.park.exchange.coordinator@volunteers.haneul-union.example:"
HEAD_SHORT = "seoul:000204:minji@haneul-union.example:"
VALUES = f"""\
{HEAD_LONG}
{HEAD_SHORT}
bcrypt: {HEAD_LONG}진짜 비밀번호 자리
bcrypt: {HEAD_LONG}틀린 비밀번호 자리
bcrypt: {HEAD_SHORT}진짜 비밀번호 자리
bcrypt: {HEAD_SHORT}틀린 비밀번호 자리
"""
CLUES = [
    ("단서 1. 로그인 기록과 도윤의 말", "두 회원의 하루치 기록입니다. 메일 주소는 가렸습니다.", TALK, ""),
    ("단서 2. 로그인을 기억하는 코드", "회원 서버가 멈춘 동안 캐시로 로그인을 받아 주는 코드입니다.", CODE, "code_checker"),
    ("단서 3. bcrypt에 넣은 글", "1번째와 2번째 줄은 두 회원의 비밀번호 앞에 붙은 글이고, 아래 네 줄은 비밀번호까지 붙인 글입니다. 비밀번호는 지어낸 것으로 바꾸었습니다.", VALUES, "length_tool"),
]
QUESTIONS = [
    ("21시 13분의 로그인은 어디에서 확인했나요?", ["캐시", "cache", "redis"], "단서 1의 '확인한 곳'을 보세요.", "캐시입니다. 회원 서버가 점검 중이라 아침에 만들어 둔 해시와 견주었습니다."),
    ("seohyun의 비밀번호 앞에 붙은 글은 몇 바이트인가요? 숫자만 적으세요.", [str(len(HEAD_LONG)), f"{len(HEAD_LONG)}바이트"], "단서 3을 도구에 넣고 첫 줄의 UTF-8 바이트를 보세요.", f"{len(HEAD_LONG)}바이트입니다. minji의 것은 {len(HEAD_SHORT)}바이트라 비밀번호가 들어갈 자리가 남습니다."),
    ("bcrypt는 앞에서부터 몇 바이트까지만 읽나요? 숫자만 적으세요.", ["72", "72바이트"], "도구의 짚을 곳에 나옵니다.", "72바이트입니다. seohyun은 비밀번호의 첫 글자도 그 안에 들지 못했습니다."),
    ("그래서 seohyun의 로그인에서 틀린 비밀번호와 맞은 비밀번호의 결과가 달라지나요? (예/아니오로 답하세요)", ["아니오", "아니요", "no", "아니"], "단서 3의 3번째와 4번째 값은 bcrypt에게 같은가요?", "아니오입니다. 캐시가 있는 하루 동안은 무엇을 넣어도 맞다고 나옵니다."),
    ("단서 2에서 해시를 만드는 줄은 몇 번째 줄인가요? 숫자만 적으세요.", ["9", "9번째", "9행"], "`bcrypt.hash`가 있는 줄입니다.", "9번째 줄입니다. 8번째 줄에서 이어 붙인 글을 그대로 넣었습니다. 20번째 줄은 같은 글로 견줍니다."),
    ("이 코드에서 bcrypt에는 무엇 하나만 넣어야 하나요?", ["비밀번호", "password", "비번"], "캐시의 이름에 이미 회원의 번호가 들어 있습니다.", "비밀번호입니다. 소금은 bcrypt가 넣어 주므로 다른 값을 붙이지 않아도 해시가 저마다 다릅니다."),
]
STORY = [("12월 28일 08:41", "seohyun이 로그인하고, 서버가 사무소, 번호, 메일 주소, 비밀번호를 이은 글의 해시를 하루 동안 기억합니다."), ("19:20", "회원 서버가 점검에 들어가 캐시로만 로그인을 확인합니다."), ("21:10", "누군가 minji의 계정에 아무 비밀번호나 넣지만 두 번 막힙니다."), ("21:13", "같은 방법으로 주소가 긴 seohyun의 계정에 들어갑니다. 비밀번호는 72바이트 뒤에 있어 견주지 않았습니다."), ("21:14", "활동비를 받는 계좌가 바뀝니다.")]
TODO = ["캐시의 로그인 해시를 모두 지우고, 고칠 때까지 회원 서버가 멈추면 로그인도 멈춥니다.", "seohyun의 계좌를 되돌리고 그날 저녁의 로그인을 모두 끊습니다.", "앞에 붙는 글이 72바이트에 가깝거나 넘는 회원을 찾아, 점검하는 동안 캐시로 로그인한 기록을 살핍니다.",
        "bcrypt에는 비밀번호만 넣고, 72바이트가 넘는 비밀번호는 정할 때 알려 줍니다.", "틀린 비밀번호로 로그인되지 않는지 보는 테스트에 아주 긴 메일 주소를 넣습니다.", "계좌를 바꿀 때는 캐시로 확인한 로그인을 받지 않습니다."]
