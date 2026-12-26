"""정규식 살펴보기: 짧은 입력으로 서버를 멈추게 할 수 있는 정규식(ReDoS)을 실행하지 않고 찾는다.

정규식을 상태 기계로 바꾼 뒤, 같은 글을 두 가지 길로 읽을 수 있는 반복이 있는지 본다.
길이 둘이면 끝에서 맞지 않을 때 모든 길을 다시 해 보느라 시간이 폭발한다.
"""

import functools
import re
import warnings
from collections import deque
from dataclasses import dataclass, field

try:
    from re import _constants as C, _parser as parser
except ImportError:  # 파이썬 3.10까지
    import sre_constants as C
    import sre_parse as parser

from flask import render_template, request

MAX_PATTERN, MAX_STATES, MAX_COPIES, BUDGET = 1000, 400, 50, 250_000
LENGTHS = (10, 20, 30, 100, 1000)
NICE = "a0 -.@/A" + "".join(map(chr, range(33, 127))) + "\t\n한é"
TAILS = ["!", "~", "한", "\n!", "a", "0", " ", "\0"]  # `$`는 맨 끝의 줄바꿈 앞에서도 맞으므로 줄바꿈 하나로는 틀리게 할 수 없다
SAMPLES = {"겹친 반복": r"^(\w+\s?)*$", "이메일": r"^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$",
           "앞뒤 빈칸": r"\s+$", "안전한 모양": r"^[\w.+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63}){1,4}$"}


LOOKS = "`(?!...)`가 갈림길을 막아 주는지는 계산하지 못합니다. 실제로는 괜찮을 수 있습니다."


class TooBig(Exception):
    pass


@dataclass
class Risk:
    level: str  # 높음, 중간, 낮음, 안전
    title: str
    why: str
    pump: str = ""  # 되풀이하면 느려지는 글
    attack: str = ""  # 공격 문자열을 만드는 식
    steps: list[tuple[int, str]] = field(default_factory=list)  # (글자 수, 해 보는 횟수)
    fixes: list[str] = field(default_factory=list)  # 자동으로 고쳐 보고 다시 확인한 정규식
    notes: list[str] = field(default_factory=list)
    exponential: bool = False  # 글자 하나마다 몇 배씩 느려지는지
    degree: int = 0  # 길이의 몇 제곱으로 느려지는지. 모르거나 해당 없으면 0


# ---- 상태 기계 만들기 ----

class Machine:
    """글자 자리마다 상태 하나. follow[p][q]는 p 다음에 q로 가는 길의 수(2에서 멈춤)."""

    def __init__(self, pattern: str, flags=0):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = parser.parse(pattern, flags)
        self.flags = tree.state.flags
        points = set(range(128)) | {0xE9, 0xD55C, 0x3000, 0x10FFFF}
        self._points(tree, points)
        if len(points) > 1500:
            raise TooBig
        self.chars = [chr(p) for p in sorted(points)]
        self.every = (1 << len(self.chars)) - 1
        self.sets, self.follow = [], []
        self.checks_end, self.notes, self.inside = False, set(), []
        self.first, self.last, self.empty = self._sequence(tree)

    def _points(self, tree, out):
        for op, arg in tree:
            if op in (C.LITERAL, C.NOT_LITERAL):
                out.add(arg)
            elif op is C.RANGE:
                out |= {max(arg[0] - 1, 0), arg[0], arg[1], min(arg[1] + 1, 0x10FFFF)}
            elif op is C.IN:
                self._points(arg, out)
            else:
                for inner in self._inner(op, arg):
                    self._points(inner, out)

    @staticmethod
    def _inner(op, arg):
        if op is C.BRANCH:
            return arg[1]
        if op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)):
            return [arg[2]]
        if op is C.SUBPATTERN:
            return [arg[3]]
        if op in (C.ASSERT, C.ASSERT_NOT):
            return [arg[1]]
        if op is C.GROUPREF_EXISTS:
            return [a for a in arg[1:] if a is not None]
        return [arg] if op is getattr(C, "ATOMIC_GROUP", 0) else []

    def _mask(self, test):
        return sum(1 << i for i, c in enumerate(self.chars) if test(c))

    def _literal(self, point):
        c = chr(point)
        same = {c, c.lower(), c.upper()} if self.flags & re.I else {c}
        return self._mask(lambda x: x in same)

    def _set(self, op, arg):
        if op is C.LITERAL:
            return self._literal(arg)
        if op is C.NOT_LITERAL:
            return self.every & ~self._literal(arg)
        if op is C.ANY:
            return self.every if self.flags & re.S else self._mask(lambda c: c != "\n")
        if op is C.RANGE:
            low, high = chr(arg[0]), chr(arg[1])
            return self._mask(lambda c: low <= c <= high or self.flags & re.I and (low <= c.lower()[:1] <= high or low <= c.upper()[:1] <= high))
        if op is C.CATEGORY:
            letter = {C.CATEGORY_DIGIT: r"\d", C.CATEGORY_NOT_DIGIT: r"\D", C.CATEGORY_SPACE: r"\s", C.CATEGORY_NOT_SPACE: r"\S",
                      C.CATEGORY_WORD: r"\w", C.CATEGORY_NOT_WORD: r"\W"}[arg]
            return self._mask(re.compile(letter, self.flags & re.A).fullmatch)
        found, negate = 0, False
        for inner, value in arg:  # IN
            if inner is C.NEGATE:
                negate = True
            else:
                found |= self._set(inner, value)
        return self.every & ~found if negate else found

    def _new(self, mask):
        if len(self.sets) >= MAX_STATES:
            raise TooBig
        self.sets.append(mask)
        self.follow.append({})
        return len(self.sets) - 1

    def _link(self, last, first):
        for p, n in last.items():
            row = self.follow[p]
            for q, k in first.items():
                row[q] = min(2, row.get(q, 0) + n * k)

    @staticmethod
    def _merge(a, b):
        return {k: min(2, a.get(k, 0) + b.get(k, 0)) for k in a.keys() | b.keys()}

    def _join(self, a, b):
        self._link(a[1], b[0])
        return (self._merge(a[0], b[0]) if a[2] else a[0], self._merge(b[1], a[1]) if b[2] else b[1], a[2] and b[2])

    def _sequence(self, tree):
        result = {}, {}, True
        for op, arg in tree:
            result = self._join(result, self._one(op, arg))
        return result

    def _one(self, op, arg):
        if op in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN):
            state = self._new(self._set(op, arg))
            return {state: 1}, {state: 1}, False
        if op is C.BRANCH:
            first, last, empty = {}, {}, False
            for branch in arg[1]:
                a, b, c = self._sequence(branch)
                first, last, empty = self._merge(first, a), self._merge(last, b), empty or c
            return first, last, empty
        if op is C.SUBPATTERN:
            old, self.flags = self.flags, (self.flags | arg[1]) & ~arg[2]
            result = self._sequence(arg[3])
            self.flags = old
            return result
        if op in (C.MAX_REPEAT, C.MIN_REPEAT):
            return self._repeat(*arg)
        if op is getattr(C, "POSSESSIVE_REPEAT", 0) or op is getattr(C, "ATOMIC_GROUP", 0):
            # 한 번 읽으면 되돌아가지 않는다. 안쪽은 따로 보고, 바깥에서는 되돌아가지 않는 한 글자로 본다.
            self.inside.append(arg[2] if op is not C.ATOMIC_GROUP else arg)
            self.notes.add("되돌아가지 않는 묶음은 안쪽만 따로 봤습니다.")
            state = self._new(self.every)
            return {state: 1}, {state: 1}, op is not C.ATOMIC_GROUP and arg[0] == 0
        if op is C.AT:
            if arg not in (C.AT_BEGINNING, C.AT_BEGINNING_STRING):
                self.checks_end = True
        elif op in (C.ASSERT, C.ASSERT_NOT):
            self.checks_end = True
            self.inside.append(arg[1])
            if op is C.ASSERT_NOT:
                self.notes.add(LOOKS)
        elif op in (C.GROUPREF, C.GROUPREF_EXISTS):
            self.checks_end = True
            self.notes.add("앞의 묶음을 다시 가리키는 부분(`\\1` 등)은 계산에 넣지 못했습니다.")
        return {}, {}, True

    def _repeat(self, low, high, body):
        if high == 0:
            return {}, {}, True
        many = high is C.MAXREPEAT or high > MAX_COPIES
        if many and low == high:  # 정확히 정한 횟수는 길이 하나뿐이라 줄여도 뜻이 같다
            low, many, high = MAX_COPIES, False, MAX_COPIES
        low = min(low, MAX_COPIES)
        result = None
        for copy in reversed(range(max(low, 1) if many else high)):
            one = self._sequence(body)
            if many and result is None:
                self._link(one[1], one[0])
            whole = one if result is None else self._join(one, result)
            result = whole if copy < low else (whole[0], whole[1], True)
        return result


# ---- 갈림길 찾기 ----

def groups(nodes, edges):
    """서로 오갈 수 있는 상태끼리 묶는다(Tarjan). edges(v)는 다음 상태들. {상태: 묶음 번호}"""
    index, low, group, stack = {}, {}, {}, []
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        work = [(root, iter(edges(root)))]
        while work:
            v, rest = work[-1]
            for w in rest:
                if w not in index:
                    index[w] = low[w] = len(index)
                    stack.append(w)
                    work.append((w, iter(edges(w))))
                    break
                if w not in group:
                    low[v] = min(low[v], index[w])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[v])
                if low[v] == index[v]:
                    while True:
                        w = stack.pop()
                        group[w] = index[v]
                        if w == v:
                            break
    return group


class Search:
    def __init__(self, machine, anywhere):
        self.m, self.left = machine, BUDGET
        self.sets, self.follow = list(machine.sets), [dict(row) for row in machine.follow]
        self.start = dict(machine.first)
        self.front = None
        if anywhere:  # 글의 어느 자리에서나 시작해 볼 수 있다
            self.front = len(self.sets)
            self.sets.append(machine.every)
            self.follow.append({**machine.first, self.front: 1})
            self.start[self.front] = 1
        self.group = groups(range(len(self.sets)), lambda p: [q for q in self.follow[p] if self.sets[q]])
        sizes = {}
        for p, g in self.group.items():
            sizes.setdefault(g, []).append(p)
        self.loops = {g: ps for g, ps in sizes.items() if len(ps) > 1 or ps[0] in self.follow[ps[0]]}

    def letter(self, mask):
        return next((c for c in NICE if c in self.m.chars and mask >> self.m.chars.index(c) & 1), self.m.chars[(mask & -mask).bit_length() - 1])

    def path(self, starts, goal, step):
        """starts에서 goal(상태)이 참인 곳까지의 글. step(상태)은 (다음, 글자 묶음)들."""
        seen, queue = {s: None for s in starts}, deque(starts)
        while queue:
            v = queue.popleft()
            for w, mask in step(v):
                self.left -= 1
                if self.left < 0:
                    raise TooBig
                if goal(w):
                    word = [self.letter(mask)]
                    while seen[v]:
                        v, mask = seen[v]
                        word.append(self.letter(mask))
                    return w, "".join(reversed(word))
                if w not in seen:
                    seen[w] = (v, mask)
                    queue.append(w)
        return None

    def together(self, states, inside=None):
        """여러 상태가 같은 글자를 함께 읽고 가는 곳들."""
        def go(at, mask, chosen):
            if at == len(states):
                yield tuple(chosen), mask
                return
            for q in self.follow[states[at]]:
                shared = mask & self.sets[q]
                self.left -= 1
                if shared and (inside is None or self.group[q] in inside):
                    yield from go(at + 1, shared, [*chosen, q])
        if self.left < 0:
            raise TooBig
        return go(0, self.m.every, [])

    def double(self):
        """한 반복 안에서 같은 글을 읽는 길이 둘인 곳: (상태, 되풀이할 글)"""
        for g, states in self.loops.items():
            step = functools.cache(lambda pair, g=g: list(self.together(pair, {g})))
            pairs = groups([(p, p) for p in states], lambda pair: [w for w, _mask in step(pair)])
            for p in states:
                for q, count in self.follow[p].items():
                    if count > 1 and self.group[q] == g and self.sets[q]:
                        head = self.letter(self.sets[q])
                        back = "" if q == p else self.path([(q,)], lambda s, p=p: s == (p,), lambda s: self.together(s, {g}))[1]
                        return p, head + back
            home = {pairs[p, p] for p in states}
            for pair, number in pairs.items():
                if pair[0] != pair[1] and number in home:
                    p = next(p for p in states if pairs[p, p] == number)
                    there = self.path([(p, p)], lambda s, pair=pair: s == pair, step)[1]
                    return p, there + self.path([pair], lambda s, p=p: s == (p, p), step)[1]
        return None

    def chains(self):
        """이어진 두 반복이 같은 글을 나눠 읽는 곳: {(앞 묶음, 뒤 묶음): (앞 상태, 뒤 상태, 되풀이할 글)}"""
        found = {}
        reach = {}
        for p in sorted(range(len(self.sets)), reverse=True):
            seen, todo = {p}, [p]
            while todo:
                for q in self.follow[todo.pop()]:
                    if q not in seen:
                        seen.add(q)
                        todo.append(q)
            reach[p] = seen
        for a, ps in self.loops.items():
            for b, qs in self.loops.items():
                if a == b or qs[0] not in reach[ps[0]]:
                    continue
                if not functools.reduce(int.__or__, (self.sets[p] for p in ps)) & functools.reduce(int.__or__, (self.sets[q] for q in qs)):
                    continue
                between = {self.group[s] for s in reach[ps[0]] if qs[0] in reach[s]}
                for p in ps:
                    for q in qs:
                        def step(s):
                            for (x, y, z), mask in self.together(s, between):
                                if self.group[x] == a and self.group[z] == b:
                                    yield (x, y, z), mask
                        hit = self.path([(p, p, q)], lambda s, goal=(p, q, q): s == goal, step)
                        if hit:
                            found[a, b] = p, q, hit[1]
                            break
                    if (a, b) in found:
                        break
        return found

    def lead(self, state):
        """처음부터 이 상태까지 오는 글."""
        if state == self.front:
            return ""
        rows = [((q,), self.sets[q]) for q in self.start if self.sets[q] and q != self.front]
        hit = self.path(["시작"], lambda s: s == (state,), lambda s: rows if s == "시작" else self.together(s))
        return hit[1] if hit else ""

    def steps(self, text):
        """되돌아가며 모두 해 본다면 글자를 몇 번 읽는지."""
        now, total = None, 0
        for c in text:
            bit = 1 << self.m.chars.index(c)
            after = {}
            for row, n in [(self.start, 1)] if now is None else [(self.follow[p], n) for p, n in now.items()]:
                for q, k in row.items():
                    if self.sets[q] & bit:
                        after[q] = after.get(q, 0) + n * k
            total += sum(after.values())
            now = after
        return total, now or {}

    def tail(self, text):
        """붙이면 어느 길로도 맞지 않게 되는 글자."""
        for c in TAILS:
            if not set(self.steps(text + c)[1]) & set(self.m.last):
                return c
        return None


def big(number) -> str:
    for size, name in ((10**16, "경"), (10**12, "조"), (10**8, "억"), (10**4, "만")):
        if number >= size:
            return "1경 번 넘게" if name == "경" else f"약 {number / size:,.0f}{name} 번"
    return f"{number:,}번"


def quote(text) -> str:
    return repr(text)


# ---- 판단 ----

def read_pattern(text: str) -> tuple[str, int, list[str]]:
    """파이썬의 r"..."와 자바스크립트의 /.../i도 읽는다."""
    text, flags, notes = text.strip(), 0, []
    if m := re.fullmatch(r"/(.+)/([a-z]{0,8})", text, re.S):
        text = re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", m[1]).replace(r"\/", "/")
        text = re.sub(r"\\k<(\w+)>", r"(?P=\1)", text)
        flags = (re.I if "i" in m[2] else 0) | (re.S if "s" in m[2] else 0) | (re.M if "m" in m[2] else 0)
        notes.append("자바스크립트 정규식으로 읽었습니다.")
    elif m := re.fullmatch(r"[rRuU]?(\"\"\"|'''|\"|')(.+)\1", text, re.S):
        text = m[2]
    return text, flags, notes


def judge(pattern: str, flags=0, search=True) -> Risk:
    """search: 글의 아무 자리에서나 찾는지(re.search). 못 읽으면 re.error."""
    if len(pattern) > MAX_PATTERN:
        raise re.error(f"{MAX_PATTERN}글자까지 볼 수 있습니다")
    try:
        return _judge(pattern, flags, search)
    except TooBig:
        return Risk("알 수 없음", "너무 복잡해서 끝까지 보지 못했습니다", "정규식이 길거나 반복이 많아 정해 둔 계산량을 넘었습니다. 안전하다는 뜻이 아닙니다. 나눠서 넣어 보세요.")
    except (RecursionError, OverflowError):
        raise re.error("너무 깊거나 큰 정규식입니다") from None


def _judge(pattern, flags, search) -> Risk:
    machine = Machine(pattern, flags)
    for inner in machine.inside:
        # 앞뒤를 살피는 부분과 되돌아가지 않는 묶음의 안쪽은 따로 한 번 더 본다.
        part = Machine("", machine.flags & ~re.X)
        part.chars, part.every, part.checks_end = machine.chars, machine.every, False
        part.first, part.last, part.empty = part._sequence(inner)
        machine.inside += part.inside
        if len(machine.inside) > 50:
            raise TooBig
        look = Search(part, False)
        if hit := look.double():
            if not _finishes(look, look.group[hit[0]]):
                return _report(look, "높음", hit[0], hit[1], machine, pattern, flags)
    begins = re.match(r"(?:\(\?[aiLmsux]+\))?(?:\^|\\A)", pattern) and not (machine.flags & re.M)
    look = Search(machine, search and not begins)
    if hit := look.double():
        level = "중간" if _finishes(look, look.group[hit[0]]) else "높음"
        return _report(look, level, hit[0], hit[1], machine, pattern, flags)
    found = {pair: row for pair, row in look.chains().items() if not _finishes(look, pair[1])}
    inner = {pair: row for pair, row in found.items() if row[0] != look.front}
    for rows, level in ((inner, "제곱"), (found, "찾기")):
        if rows:
            degree = 1 + _longest(set(found))
            p, _q, word = next(iter(rows.values()))
            return _report(look, level, p, word, machine, pattern, flags, degree)
    return Risk("안전", "느려지는 모양을 찾지 못했습니다", "같은 글을 두 가지 길로 읽을 수 있는 반복이 없어, 글이 길어져도 걸리는 시간이 길이만큼만 늘어납니다.", notes=sorted(machine.notes))


def _finishes(look, group) -> bool:
    """반복이 끝나는 자리에서 그대로 성공하는지. 그러면 되돌아갈 일이 없다."""
    return not look.m.checks_end and any(p in look.m.last for p in look.loops[group])


def _longest(pairs) -> int:
    after = {}
    for a, b in pairs:
        after.setdefault(a, set()).add(b)

    @functools.cache
    def depth(a):
        return max((1 + depth(b) for b in after.get(a, ())), default=0)
    return max(map(depth, list(after)), default=0)


def _report(look, level, state, word, machine, pattern, flags, degree=0) -> Risk:
    lead = look.lead(state)
    tail = look.tail(lead + word * 3) or ""
    steps = []
    for size in LENGTHS:
        times = max(1, (size - len(lead) - len(tail)) // len(word))
        steps.append((len(lead) + times * len(word) + len(tail), big(look.steps(lead + word * times + tail)[0])))
    notes = sorted(machine.notes)
    if level == "높음":
        title, why = "짧은 글로 멈추게 할 수 있음", "반복 안에서 같은 글을 두 가지로 나눠 읽을 수 있습니다. 끝에서 맞지 않으면 나누는 방법을 모두 해 보는데, 글이 조금만 길어져도 그 수가 몇 배씩 늘어납니다."
    elif level == "중간":
        title, why = "쓰는 방법에 따라 멈출 수 있음", "반복 안에서 같은 글을 두 가지로 나눠 읽을 수 있습니다. 지금은 끝을 확인하지 않아 바로 성공하지만, `re.fullmatch`로 쓰거나 끝에 `$`를 붙이면 짧은 글로 멈추게 할 수 있습니다."
    elif level == "제곱":
        level, title = "높음" if degree > 3 else "중간", "긴 글에서 아주 느려짐"
        why = f"이어진 반복이 같은 글자를 나눠 가질 수 있어, 걸리는 시간이 길이의 {degree}제곱으로 늘어납니다. 몇만 글자를 받는 곳이면 서버가 멈출 수 있습니다."
    else:
        level, title = "낮음", "긴 글에서 찾을 때 느려짐"
        why = "찾기(`re.search`)는 글의 모든 자리에서 다시 시작합니다. 반복이 끝까지 읽고 실패하는 일을 자리마다 되풀이해, 걸리는 시간이 길이의 제곱으로 늘어납니다. `re.match`나 `re.fullmatch`로 쓰면 이 문제는 없습니다."
    attack = " + ".join(([quote(lead)] if lead and lead != word else []) + [f"{quote(word)} * {5000 if degree else 30}"] + ([quote(tail)] if tail else []))
    return Risk(level, title, why, word, attack, steps, [] if degree else simpler(pattern, flags), notes, not degree, degree)


SIMPLE = r"(?:\\[wdsWDS]|\\[^\w\s]|\[(?:[^\]\\]|\\.)+\]|[\w ])"
NESTED = re.compile(rf"\((?:\?:|\?P?<\w+>)?({SIMPLE})([+*])\)([+*])")
WORDS = re.compile(rf"\((?:\?:)?({SIMPLE})\+({SIMPLE})([?*])\)([+*])")


def simpler(pattern, flags) -> list[str]:
    """흔한 모양을 뜻이 같게 고쳐 보고, 다시 확인해 안전한 것만 돌려준다."""
    tries = []
    new = NESTED.sub(lambda m: m[1] + ("+" if m[2] == m[3] == "+" else "*"), pattern)
    if new != pattern:
        tries.append(new)
    # (\w+\s?)* : 낱말 사이에 구분 글자가 꼭 하나 있게 한다
    def words(m):
        more = "+" if m[3] == "*" else ""
        return f"(?:{m[1]}+(?:{m[2]}{more}{m[1]}+)*{m[2]}{m[3]})" + ("?" if m[4] == "*" else "")
    new = WORDS.sub(words, pattern)
    if new != pattern:
        tries.append(new)
    good = []
    for new in tries:
        try:
            risk = _judge(new, flags, False)
        except (re.error, TooBig):
            continue
        if risk.level == "안전":
            good.append(new)
    return good


def register(app):
    @app.route("/tools/regex", methods=["GET", "POST"])
    def regex_tool():
        text = request.form.get("sample") if request.form.get("sample") in SAMPLES.values() else request.form.get("text", "")
        risk = error = None
        if request.method == "POST":
            try:
                pattern, flags, notes = read_pattern(text)
                if not pattern:
                    raise re.error("정규식을 넣어 주세요")
                risk = judge(pattern, flags)
                risk.notes = notes + risk.notes
            except re.error as exc:
                message = str(exc)
                error = message + "." if re.search("[가-힣]", message) else "정규식으로 읽지 못했습니다. 괄호와 대괄호가 닫혔는지 확인해 주세요."
        return render_template("regex_tool.html", risk=risk, error=error, text=text[:MAX_PATTERN], samples=SAMPLES)
