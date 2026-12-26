"""패킷 자동 분석 페이지: 파일 올리기, 예제 분석, 버튼으로 바로 캡처하기."""

import math
import secrets
import time
from collections import Counter, OrderedDict
from pathlib import Path
from threading import Lock, Thread

from flask import Response, abort, redirect, render_template, request, url_for

from lab import live_capture
from lab import case_study3
from lab.deep import TOPICS
from lab.page_analyze import analyze_page
from lab.lessons import LABS
from lab.pcap_auto import LOCAL_NOTE, VERDICTS, Bodies, analyze, compare, as_text, frame_list, secret_values, talk
from lab.pcap_base import SEVERITY_ORDER, clean, duration
from lab.pcap_block import attackers, nftables, suricata, windows
from lab.pcap_challenge import mark
from lab.pcap_from_lab import CASES, lab_capture
from lab.pcap_quiz import make_quiz
from lab.pcap_reader import CaptureError

SAMPLES = {"1": "sample-attack.pcap", "http3": "sample-http3.pcapng"}
LIVE_SECONDS = (10, 30, 60)
MAX_KEYLOG = 5_000_000
MAX_PAGES = 100  # 한 번에 분석하는 페이지 수
KEEP = 5  # 보고서는 메모리에만, 최근 것만 둔다


def register(app):
    app.add_template_global(frozenset(CASES), "packet_labs")
    app.add_template_filter(duration, "duration")
    reports = OrderedDict()
    live = {"state": "idle", "until": 0.0, "result": ""}
    lock = Lock()

    def keep(report):
        key = secrets.token_hex(8)
        with lock:
            reports[key] = report
            while len(reports) > KEEP:
                reports.popitem(last=False)
        return key

    def home(error=None, status=200):
        return render_template("packets_auto.html", recent=list(reversed(reports.items())), error=error, choices=LIVE_SECONDS,
                               has_wireshark=bool(live_capture.find_dumpcap())), status

    @app.get("/packets/auto")
    def packets_auto():
        return home()

    @app.post("/packets/auto")
    def packets_auto_upload():
        if name := SAMPLES.get(request.form.get("sample", "")):
            data = (Path(__file__).parent / "captures" / name).read_bytes()
        elif request.form.get("case"):
            data, name = case_study3.capture(), case_study3.FILE_NAME
        else:
            upload = request.files.get("file")
            if not upload or not upload.filename:
                return home("분석할 캡처 파일을 골라 주세요.", 400)
            data, name = upload.read(), upload.filename
        try:
            keys = request.files.get("keys")
            keylog = keys.read(MAX_KEYLOG).decode("ascii", "replace") if keys else ""
            key = keep(analyze(data, name, keylog))
        except CaptureError as exc:
            return home(str(exc), 400)
        return redirect(url_for("packets_report", key=key))

    @app.get("/packets/auto/report/<key>")
    def packets_report(key):
        report = reports.get(key)
        if not report:
            abort(404, "보고서가 없습니다. 서버를 다시 켜면 보고서가 지워지므로 다시 분석해 주세요.")
        if request.args.get("format") == "txt":
            return Response(as_text(report), content_type="text/plain; charset=utf-8", headers={
                "Content-Disposition": "attachment; filename=packet-report.txt"})
        if request.args.get("format") == "html":
            items = [{"severity": f.severity, "title": f.title, "verdict": f.verdict, "why": f.why, "fix": f.fix,
                      "place": f"{f.where}, {report.unit} {frame_list(f.frames)}", "source": "\n".join(f.evidence),
                      "bad": f.bad, "good": f.good} for f in report.findings]
            return Response(render_template(
                "report_print.html", heading="패킷 분석 보고서", items=items, notes=report.notes,
                about=f"{report.name}, {report.unit} {report.total}개, {duration(report.seconds)}"),
                headers={"Content-Disposition": "attachment; filename=packet-report.html"})
        return render_template("packets_report.html", report=report, key=key, frame_list=frame_list,
                               local_note=LOCAL_NOTE, verdicts=VERDICTS,
                               talks={m.no for m in report.messages},
                               has_pages=any(map(is_html, report.messages)))

    @app.get("/packets/labs")
    def packets_labs():
        return render_template("packets_labs.html", labs=[x for x in LABS if x.key in CASES], cases=CASES)

    @app.post("/packets/labs")
    def packets_labs_analyze():
        name = request.form.get("lab", "")
        if name not in CASES:
            abort(404)
        return redirect(url_for("packets_report", key=keep(analyze(lab_capture(name), f"lab-{name}.pcap"))))

    @app.get("/packets/labs/<name>.pcap")
    def packets_labs_file(name):
        if name not in CASES:
            abort(404)
        return Response(lab_capture(name), content_type="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f"attachment; filename=lab-{name}.pcap"})

    def need(key):
        return reports.get(key) or abort(404, "보고서가 없습니다. 캡처를 다시 분석해 주세요.")

    @app.get("/packets/auto/report/<key>/quiz")
    def packets_quiz(key):
        report = need(key)
        if report.unit != "패킷":
            abort(404, "문제는 Wireshark로 푸는 것이라, 패킷 캡처 파일에서만 만들 수 있습니다.")
        return render_template("packets_challenge.html", key=key, name=report.name,
                               **mark(make_quiz(report), request.args))

    @app.get("/packets/auto/report/<key>/rules")
    def packets_rules(key):
        report = need(key)
        rules = suricata(report)
        if request.args.get("format") == "rules":
            return Response("\n".join(rules) + "\n", content_type="text/plain; charset=utf-8", headers={
                "Content-Disposition": "attachment; filename=lab.rules"})
        found = attackers(report)
        return render_template("packets_rules.html", key=key, rules=rules, attackers=found,
                               windows=windows(found), nft=nftables(found))

    @app.get("/packets/auto/compare")
    def packets_compare():
        before, after = (reports.get(request.args.get(name, "")) for name in ("before", "after"))
        if not before or not after:
            abort(404, "비교할 보고서가 없습니다. 캡처 두 개를 먼저 분석해 주세요.")
        return render_template("packets_compare.html", before=before, after=after, groups=compare(before, after))

    @app.get("/packets/auto/report/<key>/talk/<int:no>")
    def packets_talk(key, no):
        report = reports.get(key)
        message, count, i = pick(report, no)
        if not message:
            abort(404, "대화를 찾지 못했습니다. 캡처를 다시 분석해 주세요.")
        asked, answered = talk(message, secret_values(report))
        return render_template("packets_talk.html", key=key, m=message, unit=report.unit, asked=asked, answered=answered,
                               is_html=is_html(message), count=count, i=i)

    def pick(report, no):
        """(고른 요청, 이 패킷에 담긴 요청 수, 몇 번째인지)"""
        found = report.messages_at(no) if report else []
        i = request.args.get("i", 0, type=int)
        return (found[i] if 0 <= i < len(found) else None), len(found), i

    def is_html(m):
        return bool(m.reply_body) and "html" in dict(m.reply_headers).get("content-type", "").lower()

    def read_page(m, source, secrets):
        address = f"{'https' if m.encrypted else 'http'}://{m.host}{m.url}"
        return analyze_page(source, address, m.reply_headers, secrets)

    @app.get("/packets/auto/report/<key>/pages")
    def packets_pages(key):
        """캡처에 담긴 HTML 페이지를 모두 분석해 같은 문제끼리 묶는다. 같은 주소는 마지막으로 받은 것만 본다."""
        report = need(key)
        latest = {(m.method, m.host, m.path): m for m in report.messages if is_html(m)}
        lost = {(m.method, m.host, m.path) for m in report.messages if m.status == 200 and not m.reply_body
                and m.method != "HEAD" and "html" in dict(m.reply_headers).get("content-type", "").lower()}
        bodies, secrets, rows, groups, unread = Bodies(), secret_values(report), [], {}, len(lost - latest.keys())
        for m in list(latest.values())[:MAX_PAGES]:
            source = bodies.text(m)
            if not source:
                unread += 1
                continue
            page = read_page(m, source, secrets)
            order = next(i for i, other in enumerate(report.messages_at(m.no)) if other is m)
            link = url_for("packets_page", key=key, no=m.no, i=order or None)
            counts = Counter(issue.severity for issue in page.issues)
            rows.append((m, page, link, [(s, counts[s]) for s in SEVERITY_ORDER if counts[s]]))
            for issue in page.issues:
                _first, places = groups.setdefault((issue.severity, issue.title), (issue, {}))
                places.setdefault(link, f"{m.method} {m.host}{clean(m.path)}")
        rows.sort(key=lambda row: [-dict(row[3]).get(s, 0) for s in SEVERITY_ORDER])
        found = sorted(groups.values(), key=lambda g: (SEVERITY_ORDER.index(g[0].severity), -len(g[1])))
        return render_template("packets_pages.html", key=key, name=report.name, rows=rows, groups=found, topics=TOPICS,
                               unread=unread, left=max(0, len(latest) - MAX_PAGES))

    @app.get("/packets/auto/report/<key>/page/<int:no>")
    def packets_page(key, no):
        """캡처에 잡힌 응답 HTML을 페이지 분석에 넘긴다. 서버에 다시 요청하지 않는다."""
        report = reports.get(key)
        m, _count, i = pick(report, no)
        source = Bodies().text(m) if m and is_html(m) else ""
        if not source:
            abort(404, "이 응답에는 분석할 HTML이 없습니다.")
        page = read_page(m, source, secret_values(report))
        return render_template("page_analyze.html", page=page, topics=TOPICS, scannable=False,
                               note=f"{report.unit} {m.response_no}번에 담긴 페이지를 분석했습니다. 서버에 다시 접속하지 않았습니다.",
                               back=url_for("packets_talk", key=key, no=no, i=i or None))

    def capture_and_analyze(seconds, port):
        try:
            data = live_capture.capture_loopback(seconds, port)
            state, result = "done", keep(analyze(data, f"실시간 캡처 {seconds}초"))
        except CaptureError as exc:
            state, result = "failed", str(exc)
        except Exception:
            app.logger.exception("실시간 캡처 분석 실패")
            state, result = "failed", "분석 중 오류가 났습니다. 서버 창의 기록을 확인해 주세요."
        with lock:
            live.update(state=state, result=result)

    @app.post("/packets/auto/live")
    def packets_live_start():
        seconds = request.form.get("seconds", type=int)
        if seconds not in LIVE_SECONDS:
            abort(400, "캡처 시간이 올바르지 않습니다.")
        with lock:
            if live["state"] != "running":
                live.update(state="running", until=time.monotonic() + seconds, result="")
                port = int(request.environ["SERVER_PORT"])
                Thread(target=capture_and_analyze, args=(seconds, port), daemon=True).start()
        return redirect(url_for("packets_live"))

    @app.get("/packets/auto/live")
    def packets_live():
        with lock:
            now = dict(live)
        if now["state"] == "done":
            return redirect(url_for("packets_report", key=now["result"]))
        if now["state"] == "failed":
            return home(now["result"])
        if now["state"] == "idle":
            return redirect(url_for("packets_auto"))
        left = max(0, math.ceil(now["until"] - time.monotonic()))
        # 자바스크립트 없이, 캡처가 끝날 때쯤 브라우저가 스스로 다시 열게 한다.
        return render_template("packets_live.html", left=left), 200, {"Refresh": str(left + 2)}
