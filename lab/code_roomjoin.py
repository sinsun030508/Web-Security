"""실시간 연결에서, 남의 주문이나 회원의 방에 확인 없이 들어가게 하는 코드(roomjoin)를 찾는다."""

import re

from lab.code_shared import NOTE

LANGS = {"js", "python", "cs", "ruby", "php"}
# 이름만 보아도 한 사람의 것인 방. room이나 chat은 누구나 들어가는 방일 수 있어 보지 않는다
PRIVATE = r"(?:user|member|customer|client_?id|account|order|invoice|payment|ticket|support|conversation|private|dm_|patient|admin|notif|inbox|remote|screen|device)"
JOINS = {
    "js": re.compile(r"\b(?:socket|client|conn(?:ection)?)\.join\(([^\n]{1,160})\)"),
    "python": re.compile(r"\bjoin_room\(([^\n]{1,160})\)|\.enter_room\(\s{0,3}sid\s{0,3},([^\n]{1,160})\)"),
    "cs": re.compile(r"\bGroups\.AddToGroupAsync\(\s{0,3}Context\.ConnectionId\s{0,3},([^\n]{1,160})\)"),
    "ruby": re.compile(r"\bstream_(?:from|for)\b([^\n]{1,160})"),
}
STARTS = {
    "js": re.compile(r"\.on\(\s{0,3}[\"'][\w:. -]{1,60}[\"']\s{0,3},\s{0,3}(?:async\s{0,3})?(?:([^\n=>]{1,160})=>|function\s{0,3}\w{0,40}\s{0,3}\(([^)\n]{0,160})\))|@MessageBody\([^)\n]{0,40}\)\s{0,3}([^\n]{1,100})"),
    "python": re.compile(r"^[ \t]*(?:async )?def \w{1,60}\(([^\n]{0,160})\)"),
    "cs": re.compile(r"\bpublic\s(?:async\s)?(?:override\s)?(?:virtual\s)?(?:Task|void|ValueTask)(?:<[^>\n]{1,60}>)?\s\w{1,60}\(([^)\n]{1,160})\)"),
    "ruby": re.compile(r"^[ \t]*def \w{1,60}"),
}
USES = {
    "js": re.compile(r"socket\.io|@nestjs/websockets|@SubscribeMessage|\bio\.on\("),
    "python": re.compile(r"\bflask_socketio\b|\bsocketio\b"),
    "cs": re.compile(r"\bHub\b"),
    "ruby": re.compile(r"ApplicationCable::Channel|ActionCable"),
}
EVENT = re.compile(r"@\w{1,40}\.(?:on|event)\b")
# 누구인지, 그 사람의 것인지 보는 코드
CHECKED = re.compile(r"(?i)\bif\b|\bunless\b|\breject\b|\bcurrent_?user\b|\bsession\b|\b(?:socket|client)\.(?:data|user|request|handshake|decoded)|Context\.(?:User|UserIdentifier|GetHttpContext)|\b\w{0,30}(?:allow|authori[sz]|permi|verif|check|ensure|assert|validat|canjoin|can_|belongs|ismember|is_member|owns|guard)\w{0,30}|\babort\(|\braise\b|\bthrow\b")
CHANNEL = re.compile(r"\bBroadcast::channel\(\s{0,3}[\"'][^\"'\n]{0,80}\{\w{1,40}\}[^\"'\n]{0,40}[\"']\s{0,3},\s{0,3}(?:(?:static\s)?fn\s{0,3}\([^)\n]{0,120}\)\s{0,3}=>\s{0,3}true\s{0,3}\)|(?:static\s)?function\s{0,3}\([^)\n]{0,120}\)\s{0,3}(?::\s{0,3}bool\s{0,3})?\{\s{0,200}return\s{1,3}true;)")


def names(params):
    """손잡이가 받은 값의 이름. 타입과 기본값은 뺀다."""
    return {w for w in re.findall(r"[A-Za-z_]\w{0,60}", params or "") if w not in ("self", "string", "int", "long", "Guid", "async", "function", "any", "sid", "callback", "cb", "ack", "socket", "client", "str", "number")}


def add_roomjoin(text, out):
    lang = out.lang
    if len(text) > 400_000:
        return
    if lang == "php":
        for m in CHANNEL.finditer(text):
            no = text.count("\n", 0, m.start()) + 1
            if not NOTE.match(out.rows[no - 1]):
                out.add("roomjoin", no, "높음")
        return
    if not USES[lang].search(text):
        return
    for no, row in enumerate(out.rows, 1):
        if len(row) > 1000 or NOTE.match(row) or not (m := JOINS[lang].search(row)):
            continue
        room = next(g for g in m.groups() if g)
        if not re.search(PRIVATE, room, re.I):
            continue
        for back in range(no, max(0, no - 13), -1):
            if first := STARTS[lang].search(out.rows[back - 1]):
                break
        else:
            continue
        if lang == "ruby":
            given = {w for w in ("params", "data") if re.search(rf"\b{w}\[", room)}
        else:
            given = names(next((g for g in first.groups() if g), ""))
        if lang == "python" and not any(EVENT.search(r) for r in out.rows[max(0, back - 4):back - 1]):
            continue
        used = [w for w in given if re.search(rf"\b{re.escape(w)}\b", room)]
        if not used:
            continue
        between = "\n".join(out.rows[back - 1:no])
        for w in used:  # 값이 비었는지만 보는 것은 확인이 아니다
            between = re.sub(rf"\bif\b[ (]{{0,3}}(?:!|not )?{re.escape(w)}(?:\??\.\w{{1,40}})?\)?[ \t]{{0,3}}(?:[:{{]|return\b)", "", between)
        if not CHECKED.search(between):
            out.add("roomjoin", no, "중간")
