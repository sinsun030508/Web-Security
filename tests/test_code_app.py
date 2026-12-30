import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code, suffix

HEAD = '<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
NET = '<network-security-config>\n'


def found(text, name=""):
    result = check_code(text, name or "붙여 넣은 코드")
    assert not result.error and result.lang == "app"
    return [(i.key, i.line) for i in result.issues]


def app(given="", inside=""):
    return f"{HEAD}<application\n  {given}>\n{inside}\n</application>\n</manifest>\n"


def part(kind, given="", inside=""):
    return app("", f'<{kind} android:name=".A" android:exported="true" {given}>{inside}</{kind}>')


VIEW = '<intent-filter><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="{}" android:host="{}"/></intent-filter>'


@pytest.mark.parametrize("text, key, line", [
    (app('android:debuggable="true"'), "appdebug", 4), (app('android:usesCleartextTraffic="true"'), "cleartext", 4), (app('android:allowBackup="true"'), "backup", 4),
    (part("provider"), "exported", 5), (part("service"), "exported", 5), (part("activity"), "exported", 5), (part("receiver", inside='<intent-filter><action android:name="com.example.RUN"/></intent-filter>'), "exported", 5),
    (part("activity", inside=VIEW.format("shop", "oauth")), "deeplink", 5),
    (NET + '<base-config cleartextTrafficPermitted="true"/>\n</network-security-config>', "cleartext", 2),
    (NET + '<domain-config cleartextTrafficPermitted="true"><domain>api.shop.example</domain></domain-config>\n</network-security-config>', "cleartext", 2),
    (NET + '<base-config><trust-anchors>\n<certificates src="user"/></trust-anchors></base-config>\n</network-security-config>', "usercert", 3),
    ('<paths>\n<root-path name="all" path=""/>\n</paths>', "apppath", 2),
    ('<plist version="1.0"><dict>\n<key>NSAppTransportSecurity</key><dict>\n<key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>', "cleartext", 3),
    ('<plist version="1.0"><dict>\n<key>PayClientSecret</key>\n<string>s3cr3t-9f8a7b6c5d</string></dict></plist>', "secret", 3),
])
def test_found(text, key, line):
    assert found(text) == [(key, line)]
    assert tool_for_text(text) == "code_checker"


@pytest.mark.parametrize("text", [
    app('android:allowBackup="false" android:usesCleartextTraffic="false"'), app('android:allowBackup="true" android:dataExtractionRules="@xml/rules"'),
    app('android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/net"'),
    part("provider", 'android:permission="com.example.READ"'), part("activity", inside='<intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>'),
    part("receiver", inside='<intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>'), part("activity", inside=VIEW.format("https", "shop.example")), part("activity", inside=VIEW.format("shop", "item")),
    NET + '<domain-config cleartextTrafficPermitted="true"><domain>10.0.2.2</domain><domain>localhost</domain></domain-config>\n</network-security-config>',
    NET + '<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>\n</network-security-config>',
    '<paths>\n<files-path name="a" path="shared/"/>\n</paths>',
    '<plist version="1.0"><dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/><key>NSAllowsLocalNetworking</key><true/></dict></dict></plist>',
    app("", '<!-- <provider android:exported="true"/> -->'),
])
def test_safe(text):
    assert not found(text)


def test_names_and_broken_files():
    assert [suffix(n) for n in ("app/src/main/AndroidManifest.xml", "res/xml/network_security_config.xml", "res/xml/file_paths.xml", "Info.plist")] == ["AndroidManifest.xml", *["network_security_config.xml"] * 2, ".plist"]
    assert not found(app('android:debuggable="true"'), "app/src/debug/AndroidManifest.xml")
    assert check_code("<manifest><application>", "AndroidManifest.xml").error
    assert check_code('<!DOCTYPE a [<!ENTITY b "c">]><manifest>&b;</manifest>', "AndroidManifest.xml").error
    assert check_code("<manifest>" + "<a>" * 5000, "AndroidManifest.xml").error
    assert {i.key for i in check_code(SAMPLES["app"]).issues} == {"appdebug", "cleartext", "backup", "deeplink", "exported"}


def test_large_files_are_fast():
    for piece in ('<a b="c"/>', '<provider android:exported="true"/>\n', "<!--", "<key>a</key><string>b</string>"):
        for head, end in ((HEAD + "<application>", "</application></manifest>"), ("<plist><dict>", "</dict></plist>")):
            start = time.time()
            check_code(head + piece * (200_000 // len(piece)) + end, "Info.plist")
            assert time.time() - start < 5


def test_secrets_in_test_files():
    text = 'password = "hunter2-real"\n'
    assert [check_code(text, n).issues[0].severity for n in ("app.py", "tests/test_app.py")] == ["높음", "낮음"]
    assert check_code('key = "AKIA' + 'Q3EGVXAMPLJ7KD2W"\n', "tests/test_app.py").issues[0].severity == "높음"
