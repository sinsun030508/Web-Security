"""내 브라우저의 허락 살펴보기, 알림을 보낼 주소를 확인하지 않는 코드 검사."""

import json

import pytest

from lab import apk_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.browser_tool import SAMPLES, day, extension, is_browser, look_browser, odd, prefs, sites, stamp
from lab.case_study132 import FILE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.phone_tool import STALKERS

# 크롬 159판이 실제로 적은 설정을 줄인 것
REAL = json.dumps({"profile": {"content_settings": {"exceptions": {
    "automatic_downloads": {"https://dl.example:443,*": {"last_modified": "13442835743039076", "setting": 1}},
    "fedcm_idp_signin": {"https://accounts.google.com:443,*": {"last_modified": "13442835741095457", "setting": {"chosen-objects": [{"idp-origin": "https://accounts.google.com", "idp-signin-status": False}]}}},
    "has_migrated_local_network_access": True,
    "media_stream_camera": {"http://cam.example:80,*": {"last_modified": "13442835743005885", "setting": 1}},
    "mixed_script": {"https://old.example:443,*": {"last_modified": "13442835743035240", "setting": 1}},
    "notifications": {"https://[*.]push.example,*": {"last_modified": "13442835742999964", "setting": 1}, "https://news.example:443,*": {"last_modified": "13442835742992631", "setting": 1}, "https://no.example:443,*": {"last_modified": "13442835743002963", "setting": 2}},
}}, "default_content_setting_values": {"has_migrated_local_network_access": True, "notifications": 1}, "name": "Your Chromium"}})


def told(text):
    looked = look_browser(text if isinstance(text, str) else json.dumps(text))
    return [(f.severity, f.title) for f in looked.findings], looked


def test_reads_what_chrome_writes():
    found, looked = told(REAL)
    assert found == [("높음", "모든 사이트에 묻지 않고 허락함"), ("중간", "암호화하지 않은 사이트에 허락함: 카메라"), ("중간", "보안 연결에 암호화하지 않은 내용을 섞게 함"), ("낮음", "알림을 허락한 사이트 2곳")]
    assert ("*.push.example", "알림 보내기", "2026-12-27") in looked.rows and "no.example" not in str(looked)
    assert day(stamp("2026-12-27 00:00:00")) == "2026-12-27" and day("x") == "" and day(True) == ""


def test_samples():
    found, looked = told(SAMPLES["alerts"][1])
    assert found[:3] == [("높음", "가짜 경고를 보낼 수 있는 사이트에 알림을 허락함"), ("높음", "위험한 사이트를 막아 주는 기능이 꺼져 있음"), ("중간", "앞부분만 다른 같은 사이트 여럿에 알림을 허락함")]
    assert ("meet.example", "카메라, 마이크", "2026-05-11") in looked.rows
    assert told(SAMPLES["good"][1])[0] == []
    assert [s for s, _t in told(SAMPLES["extension"][1])[0]] == ["높음", "중간", "낮음"]


@pytest.mark.parametrize("host,strange", [("mail.google.com", False), ("calendar.naver.com", False), ("news.example", False), ("192.168.0.1", False), ("goggle.com", True), ("203.0.113.9", True), ("virus-scan.example", True), ("abc.icu", True)])
def test_names(host, strange):
    assert bool(odd(host)) == strange


def test_only_the_end_of_a_name_is_not_enough():
    assert told(prefs([("https://blog.friend.xyz:443", "2026-01-01")]))[0] == [("중간", "가짜 경고를 보낼 수 있는 사이트에 알림을 허락함")]


def test_which_rules_are_allowed():
    rules = {"https://a.example:443,*": {"setting": 1, "expiration": "13000000000000000"}, "https://b.example:443,*": {"setting": 1, "expiration": "0"}, "https://c.example:443,*": {"setting": True}, "https://d.example:443,*": {"setting": 3},
             "http://[::1]:80,*": {"setting": 1}, "chrome://settings/,*": {"setting": 1}, "https://e.example:443,*": {"setting": {"precise": 2, "approximate": 1}}}
    data = {"profile": {"content_settings": {"exceptions": {"geolocation": rules}}}}
    assert [s.host for s in sites(data, "geolocation")] == ["b.example", "[::1]", "e.example"]


def test_extensions():
    def one(**more):
        return prefs(extensions=[("a" * 32, {**extension("도우미", 1, ["<all_urls>"]), **more})])
    assert told(one())[0] == [("낮음", "모든 사이트를 읽고 바꿀 수 있는 확장 프로그램 1개")]
    assert told(one(disable_reasons=[1]))[0] == [] and told(one(state=0))[0] == [] and told(one(location=5))[0] == []
    assert told(one(location=7))[0] == [("중간", "관리 정책으로 넣어 지울 수 없는 확장 프로그램")]
    assert told(one(manifest={"name": "x", "update_url": "https://up.example/x"}))[0] == [("높음", "스토어가 아닌 곳에서 새 판을 받는 확장 프로그램")]


def test_first_screen_and_proxy():
    base = {"session": {"restore_on_startup": 4, "startup_urls": ["https://www.naver.com/", "https://my.blog.example/?key=abcd"]}, "homepage": "https://find-all.click/", "homepage_is_newtabpage": True}
    found, looked = told(base)
    assert found == [("낮음", "첫 화면이나 검색을 따로 정해 둠")] and "abcd" not in str(looked.findings) and "naver" not in str(looked.findings)
    assert ("중간", "브라우저가 여는 첫 화면이나 검색이 이상한 곳으로 바뀜") in told({**base, "homepage_is_newtabpage": False})[0]
    assert told({**base, "session": {"restore_on_startup": 5, "startup_urls": ["https://x.click/"]}})[0] == []
    assert told({"profile": {"name": "a"}, "proxy": {"mode": "fixed_servers", "server": "10.0.0.9:8080"}})[1].findings[0].proof == ["proxy.server: 10.0.0.9:8080"]
    assert told({"profile": {"name": "a"}, "proxy": {"mode": "system"}})[0] == []


def test_where_it_goes():
    for _name, text in SAMPLES.values():
        assert tool_for_text(text) == "browser_tool" and tool_for_file("Preferences", text.encode()) == "browser_tool"
    assert tool_for_text(FILE) == "browser_tool" and tool_for_file("Secure Preferences", b'{"protection":{"macs":{"browser":{}}}}') == "browser_tool"
    for text in ('{"name": "x", "manifest_version": 3, "permissions": ["notifications"]}', '{"profile": {"name": "kim"}}', "설정"):
        assert not is_browser(text)


def test_page():
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/browser").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/browser", data={"csrf_token": token, "sample": "alerts"}).get_data(as_text=True)
    assert "pc-protect-alert.example" in page and "전화하지 마세요" in page
    assert "통째로" in client.post("/tools/browser", data={"csrf_token": token, "text": '{"profile": '}).get_data(as_text=True)


def test_known_stalker_name_in_a_received_app():
    name = sorted(STALKERS)[0]
    looked = apk_tool.look_app(apk_tool.make_apk(name, "도구", ("INTERNET",), (apk_tool.OPEN,)))
    assert "몰래 지켜보는 앱의 목록에 있는 이름" in [f.title for f in looked.findings]


BAD = {
    "python": 'from pywebpush import webpush\n\n@app.post("/push")\ndef push():\n    info = request.json["subscription"]\n    webpush(info, "안녕하세요", vapid_private_key=KEY)\n    return "", 204\n',
    "js": 'const webpush = require("web-push");\napp.post("/push", async (req, res) => {\n  await webpush.sendNotification(req.body, "안녕하세요");\n  res.sendStatus(204);\n});\n',
    "php": "<?php\nuse Minishlink\\WebPush\\Subscription;\n$subscription = Subscription::create(json_decode(file_get_contents('php://input'), true));\n$webPush->sendOneNotification($subscription, 'hi');\n",
    "ruby": 'class PushController < ApplicationController\n  def create\n    WebPush.payload_send(endpoint: params[:endpoint], message: "hi", p256dh: params[:p256dh], auth: params[:auth])\n  end\nend\n',
    "go": 'package main\n\nfunc push(w http.ResponseWriter, r *http.Request) {\n\tsub := &webpush.Subscription{}\n\tjson.NewDecoder(r.Body).Decode(sub)\n\twebpush.SendNotification([]byte("hi"), sub, options)\n}\n',
    "java": 'import nl.martijndwars.webpush.*;\nclass Push {\n  @PostMapping("/push")\n  void push(@RequestBody Subscription subscription) throws Exception {\n    service.send(new Notification(subscription, "hi"));\n  }\n}\n',
}


def hits(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "pushssrf"]


def test_push_address_from_the_request():
    assert {lang: hits(code, lang) for lang, code in BAD.items()} == {"python": [5], "js": [3], "php": [3], "ruby": [3], "go": [5], "java": [4]}


def test_checked_or_unrelated():
    assert hits(BAD["python"].replace("    webpush(", '    if urlsplit(info["endpoint"]).hostname not in PUSH_HOSTS:\n        abort(400)\n    webpush('), "python") == []
    assert hits(BAD["js"].replace('"web-push"', '"./push"').replace("webpush.sendNotification", "service.save"), "js") == []
    assert hits('const webpush = require("web-push");\napp.post("/off", async (req, res) => {\n  await store.remove(req.body.endpoint);\n  res.sendStatus(204);\n});\n', "js") == []
    for lang, good in HELP["pushssrf"][4].items():
        assert hits(good, lang) == []
