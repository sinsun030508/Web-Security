"""서명한 주소 살펴보기와, 링크를 너무 오래 열거나 크기를 정하지 않고 저장소를 여는 코드 찾기."""

import base64
import json

import pytest

from lab.any_tool import tool_for_text
from lab.app import create_app
from lab.case_study126 import MESSAGE
from lab.code_base import HELP
from lab.code_check import check_code
from lab.code_signed import DAY, seconds
from lab.key_tool import letters
from lab.signed_read import read_link, read_links, stamp
from lab.signed_tool import look_signed, post_form, sample_signed

NOW = 1_798_355_032  # 2026-12-27 07:03:52 UTC
SIG = letters(43, 1) + "%3D"
AZ = "https://acct.blob.core.windows.net/box"


def titles(text, now=NOW):
    return {f.title: f.severity for f in look_signed(text, now).findings}


def s3(host="my-bucket.s3.ap-northeast-2.amazonaws.com", path="a.pdf", age=600, more="", signer="AKIA"):
    return f"https://{host}/{path}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={signer}{letters(16, 2).upper()}%2F20261227%2Fap-northeast-2%2Fs3%2Faws4_request&X-Amz-Date=20261227T070352Z&X-Amz-Expires={age}&X-Amz-SignedHeaders=host{more}&X-Amz-Signature={letters(64, 3)}"


@pytest.mark.parametrize("url,place,key", [
    (s3(), "my-bucket", "a.pdf"), (s3("s3.amazonaws.com", "my-bucket/x%2By%20z.txt"), "my-bucket", "x+y z.txt"), (s3("s3.ap-northeast-2.amazonaws.com", "b.c/d/e"), "b.c", "d/e"),
    (s3("my.bucket.s3-us-west-2.amazonaws.com"), "my.bucket", "a.pdf"), (s3("abcdef0123456789abcdef0123456789.r2.cloudflarestorage.com", "b1/k/1.txt"), "b1", "k/1.txt"), (s3("minio.shop.example:9000", "b1/k"), "b1", "k"),
])
def test_s3_place(url, place, key):
    link = read_link(url)
    assert (link.kind, link.place, link.key, link.until) == ("s3", place, key, NOW + 600)


def test_s3_what_it_allows():
    assert read_link(s3()).allow == [] and read_link(s3(more="&x-id=PutObject")).allow == ["올리기"] and read_link(s3(more="%3Bcontent-type")).allow == ["올리기"]
    assert read_link(s3(more="&partNumber=3&uploadId=abc")).allow == ["올리기"] and read_link(s3(more="&response-content-disposition=attachment")).allow == ["읽기"] and read_link(s3(path="")).allow == ["목록 보기"]
    assert read_link(s3(signer="ASIA")).temp and not read_link(s3()).temp
    old = read_link(f"https://b.s3.amazonaws.com/a?AWSAccessKeyId=AKIA1&Signature=x%3D&Expires={NOW + 90 * DAY}")
    assert old.until == NOW + 90 * DAY and "7일" in old.notes[0]


@pytest.mark.parametrize("query,scope,allow,ends", [
    ("sv=2024-11-04&se=2027-01-01T00%3A00%3A00Z&sr=b&sp=r&spr=https", "파일 하나", ["읽기"], "2027-01-01"), ("sv=2024-11-04&se=2027-01-01&sr=c&sp=racwdl", "컨테이너 전체", ["읽기", "덧붙이기", "새로 만들기", "쓰기", "지우기", "목록 보기"], "2027-01-01"),
    ("sv=2024-11-04&ss=b&srt=sco&sp=rl&se=2028-01-01T00:00:00Z", "저장소 계정 전체", ["읽기", "목록 보기"], "2028-01-01"), ("sv=2024-11-04&si=pol&sr=c", "컨테이너 전체", [], ""),
    ("sv=2024-11-04&se=2028-01-01&sr=b&sp=r&skoid=o&sktid=t&ske=2027-01-02T00:00:00Z", "파일 하나", ["읽기"], "2027-01-02"),
])
def test_azure(query, scope, allow, ends):
    link = read_link(f"{AZ}/a.jpg?{query}&sig={SIG}")
    assert (link.scope, link.allow, link.until) == (scope, allow, stamp(ends)) and link.http == ("spr=https" not in query)


def test_google_and_others():
    v4 = read_link(f"https://storage.googleapis.com/gbox/x%20y.txt?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=up%40proj.iam.gserviceaccount.com%2F20261227%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261227T070352Z&X-Goog-Expires=600&X-Goog-SignedHeaders=host&X-Goog-Signature={SIG}")
    v2 = read_link(f"https://gbox.storage.googleapis.com/a?GoogleAccessId=up%40p.iam.gserviceaccount.com&Expires={NOW}&Signature={SIG}")
    assert (v4.kind, v4.place, v4.key, v4.until) == ("gcs", "gbox", "x y.txt", NOW + 600) and (v2.place, v2.until) == ("gbox", NOW)
    fire = read_link("https://firebasestorage.googleapis.com/v0/b/a.appspot.com/o/m%2F1.jpg?alt=media&token=abc")
    assert (fire.kind, fire.key, fire.until) == ("firebase", "m/1.jpg", None)
    token = ".".join(base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=") for p in ({"alg": "HS256"}, {"url": "box/가~?>.png", "iat": NOW, "exp": NOW + 60})) + ".sig"
    supa = read_link(f"https://abc.supabase.co/storage/v1/object/sign/box/a.png?token={token}")
    assert (supa.kind, supa.place, supa.until) == ("supabase", "box", NOW + 60)


@pytest.mark.parametrize("target,wide", [("https://d1.cloudfront.net/*", True), ("https://d1.cloudfront.net/v/1.mp4", False), ("https://d1.cloudfront.net/v/1.mp4?a=b", False)])
def test_cloudfront(target, wide):
    rule = {"Statement": [{"Resource": target, "Condition": {"DateLessThan": {"AWS:EpochTime": NOW + 600}, "IpAddress": {"AWS:SourceIp": "203.0.113.0/24"}}}]}
    coded = base64.b64encode(json.dumps(rule).encode()).decode().replace("+", "-").replace("=", "_").replace("/", "~")
    link = read_link(f"https://d1.cloudfront.net/v/1.mp4?Policy={coded}&Signature=x&Key-Pair-Id=K2")
    assert (link.until, link.ip, link.scope != "파일 하나") == (NOW + 600, "203.0.113.0/24", wide)


@pytest.mark.parametrize("url", ["https://a.example/?sig=1", "https://a.example/?token=abc", "https://a.example/?Signature=1", "https://[a/?X-Amz-Signature=1", "https://a.example/a?sv=1&sig=2", "https://bank.example/login?Expires=3"])
def test_others_are_not_links(url):
    assert read_link(url) is None


def test_findings():
    assert titles(f"{AZ}/a.jpg?sv=2024-11-04&se=2026-12-27T07:10:00Z&sr=b&sp=r&spr=https&sig={SIG}") == {} == titles(s3())
    assert titles(f"{AZ}/a.jpg?sv=2024-11-04&se=2027-02-27&sr=b&sp=r&spr=https&sig={SIG}") == {"한 주 넘게 열려 있는 주소": "중간"}
    assert titles(f"{AZ}/a.jpg?sv=2024-11-04&se=2030-02-27&sr=c&sp=rw&spr=https&sig={SIG}") == {"파일 하나가 아니라 통째로 여는 주소": "높음", "쓰거나 지울 수 있는 주소가 오래 열려 있음": "높음", "일 년 넘게 열려 있는 주소": "높음"}
    gone = look_signed(s3(), NOW + 601)
    assert gone.findings == [] and gone.cuts == [] and "끝남" in gone.rows[0][3] and any("모두 이미 끝난" in n for n in gone.notes)


def test_post_form():
    until = "2026-12-27T08:03:52Z"
    assert set(titles(post_form([["starts-with", "$key", ""]], until, 1))) == {"올릴 파일의 크기를 정하지 않은 허락", "아무 이름으로나 올릴 수 있는 허락"}
    assert titles(post_form([{"key": "up/1.jpg"}, {"Content-Type": "image/jpeg"}, ["content-length-range", 1, 1000]], until, 1)) == {}
    assert set(titles(post_form([["starts-with", "$key", "up/8841/"], ["content-length-range", 1, 1000]], until, 1))) == {"올릴 파일의 종류를 정하지 않은 허락"}


def test_samples_and_text():
    assert look_signed(sample_signed(True)).findings == []
    assert len(look_signed(sample_signed()).rows) == 4 and "일 년 넘게 열려 있는 주소" in titles(sample_signed())
    assert len(read_links(f'<a href="{s3().replace("&", "&amp;")}">x</a> {{"u": "{s3(path="b").replace("&", chr(92) + "u0026")}"}}')) == 2
    for text in ("", "안녕", "https://a.example/a.pdf"):
        with pytest.raises(ValueError):
            look_signed(text)


def test_signature_is_hidden():
    text = s3() + "\n" + f"{AZ}/a.jpg?sv=2024-11-04&se=2030-02-27&sr=c&sp=rw&sig={SIG}"
    shown = str(look_signed(text))
    assert letters(64, 3)[:20] not in shown and letters(43, 1)[:20] not in shown and letters(16, 2).upper() not in shown


def test_guessing():
    assert tool_for_text(MESSAGE) == tool_for_text(s3()) == tool_for_text(sample_signed()) == "signed_tool"
    assert tool_for_text("https://a.example/a?token=1") == "url_tool" and tool_for_text(f"curl '{s3()}'") != "signed_tool"
    assert set(titles(MESSAGE, stamp("2029-06-11"))) == {"파일 하나가 아니라 통째로 여는 주소", "일 년 넘게 열려 있는 주소", "HTTP로도 열리는 주소"}


def test_page():
    client = create_app(progress_path=None).test_client()
    with client.session_transaction() as session:
        session["csrf_token"] = "t"
    page = client.post("/tools/signedurl", data={"csrf_token": "t", "sample": "bad"}).text
    assert "통째로 여는 주소" in page and "이미 나간 주소를 끊는 법" in page
    assert "찾지 못했습니다" in client.post("/tools/signedurl", data={"csrf_token": "t", "text": "안녕"}).text


@pytest.mark.parametrize("text,days", [
    ("datetime.utcnow() + timedelta(days=365 * 5)", 1825), ("60 * 60 * 24 * 7", 7), ("Date.now() + 1000 * 60 * 60 * 24 * 365", 365), ("new Date(Date.now() + 30*24*60*60*1000)", 30), ("'03-09-2491'", 3650), ("7 * 24 * time.Hour", 7), ("time.Hour * 24 * 30", 30),
    ("30.days.to_i", 30), ("now()->addYears(1)", 365), ("'+7 days'", 7), ("Math.floor(Date.now() / 1000) + 60*60*24*90", 90), ("'2027-01-01'", 0), ("DateTime.UtcNow.AddHours(1)", 1 / 24), ("ttl", 0),
])
def test_seconds(text, days):
    assert seconds(text) == days * DAY


def lines(code, lang):
    return [(i.key, i.line, i.severity) for i in check_code(code, lang=lang).issues if i.key in ("longlink", "openupload")]


@pytest.mark.parametrize("lang,code,want", [
    ("python", "u = s3.generate_presigned_url('get_object', Params=p, ExpiresIn=604800)", ("longlink", 1, "낮음")), ("python", "sas = generate_container_sas(\n    account_name=a,\n    expiry=datetime.now(UTC) + timedelta(days=900),\n)", ("longlink", 3, "중간")),
    ("js", "const [url] = await file.getSignedUrl({\n  action: 'read',\n  expires: '03-09-2491',\n});", ("longlink", 3, "중간")), ("js", "await supabase.storage.from('a').createSignedUrl(path, 60 * 60 * 24 * 365);", ("longlink", 1, "중간")),
    ("php", "<?php\n$u = Storage::temporaryUrl($p, now()->addDays(30));", ("longlink", 2, "낮음")), ("java", "var a = GetObjectPresignRequest.builder()\n  .signatureDuration(Duration.ofDays(7))\n  .build();", ("longlink", 2, "낮음")),
    ("cs", "var b = new BlobSasBuilder()\n{\n  ExpiresOn = DateTimeOffset.UtcNow.AddYears(10)\n};", ("longlink", 3, "중간")), ("ruby", "obj.presigned_url(:get, expires_in: 7.days.to_i)", ("longlink", 1, "낮음")), ("go", "package a\nvar r, _ = p.PresignGetObject(ctx, in, s3.WithPresignExpires(7*24*time.Hour))", ("longlink", 2, "낮음")),
    ("python", "f = s3.generate_presigned_post(B, key, ExpiresIn=300)", ("openupload", 1, "중간")), ("js", "const f = await createPresignedPost(s3, { Bucket, Key: key, Expires: 300 });", ("openupload", 1, "중간")),
])
def test_found(lang, code, want):
    assert lines(code, lang) == [want]


@pytest.mark.parametrize("lang,code", [
    ("python", "def generate_presigned_url(name, ExpiresIn=604800):\n    pass"), ("python", "u = s3.generate_presigned_url('get_object', Params=p, ExpiresIn=3600)"), ("js", "res.cookie('a', b, { maxAge: 1000 * 60 * 60 * 24 * 30 });"),
    ("js", "// createPresignedPost(s3, {})"), ("js", "declare function createPresignedPost(client: S3Client, options: Options): Promise<Post>;"), ("python", "f = s3.generate_presigned_post(B, key, Conditions=[['content-length-range', 1, 1000]])"),
])
def test_quiet(lang, code):
    assert lines(code, lang) == []


def test_help_examples_are_quiet():
    for key in ("longlink", "openupload"):
        for lang, good in HELP[key][4].items():
            assert lines(good, lang) == []
