"""패킷 자동 분석 페이지: 파일 올리기, 예제 분석, 버튼으로 바로 캡처하기."""

import math
import secrets
import time
from collections import OrderedDict
from pathlib import Path
from threading import Lock, Thread

from flask import Response, abort, redirect, render_template, request, url_for

from lab import live_capture
from lab.pcap_auto import LOCAL_NOTE, VERDICTS, analyze, as_text, frame_list, secret_values, talk
from lab.pcap_reader import CaptureError

SAMPLE = Path(__file__).parent / "captures" / "sample-attack.pcap"
LIVE_SECONDS = (10, 30, 60)
KEEP = 5  # 보고서는 메모리에만, 최근 것만 둔다


def register(app):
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
        return render_template("packets_auto.html", error=error, choices=LIVE_SECONDS,
                               has_wireshark=bool(live_capture.find_dumpcap())), status

    @app.get("/packets/auto")
    def packets_auto():
        return home()

    @app.post("/packets/auto")
    def packets_auto_upload():
        if request.form.get("sample"):
            data, name = SAMPLE.read_bytes(), SAMPLE.name
        else:
            upload = request.files.get("file")
            if not upload or not upload.filename:
                return home("분석할 캡처 파일을 골라 주세요.", 400)
            data, name = upload.read(), upload.filename
        try:
            key = keep(analyze(data, name))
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
        return render_template("packets_report.html", report=report, key=key, frame_list=frame_list,
                               local_note=LOCAL_NOTE, verdicts=VERDICTS,
                               talks={m.no for m in report.messages})

    @app.get("/packets/auto/report/<key>/talk/<int:no>")
    def packets_talk(key, no):
        report = reports.get(key)
        message = report and report.message(no)
        if not message:
            abort(404, "대화를 찾지 못했습니다. 캡처를 다시 분석해 주세요.")
        asked, answered = talk(message, secret_values(report))
        return render_template("packets_talk.html", key=key, m=message, asked=asked, answered=answered)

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
