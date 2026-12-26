"""인증서 발급 기록 살펴보기, 그리고 함께 넓힌 루비와 러스트 검사."""

import json
import re
import time
from datetime import datetime, timedelta, timezone

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import ctlog_tool
from lab.any_tool import tool_for_file, tool_for_text
from lab.code_check import check_code
from lab.ctlog_tool import certs_of, entry, is_ctlog, look_ctlog, maker_of, root_of, sample_ctlog, write
from lab.regex_check import LOOKS, judge

ODD, STOPPED, FORGOT, SOON, GAP, STAR, INNER, STAFF, TRIAL, MANY, AGAIN = "평소와 다른 곳이 발급함", "받아 오던 인증서를 더 받지 않음", "잊고 있을지 모르는 이름", "곧 끝나는데 새로 받지 않음", "끝나기 전에 새로 받지 못할 간격", "모든 이름에 통하는 인증서", "안에서만 쓰는 이름이 공개됨", "관리자용 이름이 누구에게나 보임", "시험용 서버가 누구에게나 보임", "하루에 처음 보는 이름이 많이 생김", "같은 인증서를 자꾸 새로 받음"
NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def rows(names, *ago, days=90, maker="Let's Encrypt", base=0):
    return [entry(base + i, [names] if isinstance(names, str) else names, (NOW - timedelta(days=d)).replace(tzinfo=None).isoformat(), days, maker) for i, d in enumerate(ago)]


def look(*entries):
    return look_ctlog(write([e for group in entries for e in group]), NOW)


def found(*entries):
    return {f.title: f for f in look(*entries).findings}


STEADY = rows("shop.example", 365, 305, 245, 185, 125, 65, 5)


@pytest.mark.parametrize("more, want", [
    ([], set()), (rows("pay.shop.example", 10, maker="Google Trust Services", base=50), {ODD}), (rows("pay.shop.example", 700, maker="Google Trust Services", base=50), set()), (rows("a.shop.example", 200, 150, 100, 40, maker="Google Trust Services", base=50), set()),
    (rows("blog.shop.example", 300, 240, 180, 120, base=50), {STOPPED}), (rows("blog.shop.example", 400, 340, 280, base=50), {FORGOT}), (rows("blog.shop.example", 120, base=50), set()), (rows("blog.shop.example", 300, 240, 180, 120, base=50) + rows("*.shop.example", 5, base=80), {STAR}),
    (rows("blog.shop.example", 80, base=50), {SOON}), (rows("blog.shop.example", 60, base=50), set()), (rows("*.shop.example", 5, base=50), {STAR}), (rows("*.shop.example", 200, base=50), set()),
    (rows("db.internal.shop.example", 5, base=50), {INNER}), (rows("ip-10-0-3-7.shop.example", 5, base=50), {INNER}), (rows("admin.shop.example", 5, base=50), {STAFF}), (rows("shop-dev2.shop.example", 5, base=50), {TRIAL}), (rows("admin.shop.example", 200, base=50), set()),
    (rows("developers.shop.example", 5, base=50), set()), (rows("latest.shop.example", 5, base=50), set()), (rows([f"s{i}.shop.example" for i in range(9)], 5, base=50), {MANY}), (rows([f"s{i}.shop.example" for i in range(4)], 5, base=50), set()),
    (rows("api.shop.example", 6, 5, 4, 3, 2, base=50), {AGAIN}), (rows("api.shop.example", 40, 30, 20, 10, 2, base=50), set()),
])
def test_what_it_finds(more, want):
    assert set(found(STEADY, more)) == want


@pytest.mark.parametrize("days, ago, want", [(64, (183, 122, 61, 0), {GAP}), (64, (126, 84, 42, 0), set()), (45, (183, 122, 61, 0), {GAP}), (90, (183, 122, 61, 0), set())])
def test_gap_and_lifetime(days, ago, want):
    old = rows("shop.example", *ago[:-1], days=90)
    assert set(found(old, rows("shop.example", ago[-1], days=days, base=9))) == want


def test_same_certificate_is_counted_once():
    twice = [STEADY[0], STEADY[0] | {"id": 5, "entry_timestamp": "2026-01-01T00:00:00"}]
    certs, again = certs_of(write(twice))
    assert len(certs) == 1 and again == 1 and any("두 번" in n for n in look(twice).notes)


def test_cut_off_answer_is_told():
    assert any("10,000줄" in n for n in look([e | {"result_count": 2000} for e in STEADY]).notes) and not any("10,000줄" in n for n in look(STEADY).notes)


def test_caa_lists_only_known_makers():
    result = look(STEADY, rows("pay.shop.example", 10, maker="Google Trust Services", base=50))
    assert 'issue "letsencrypt.org"' in result.caa and "pki.goog" not in result.caa and 'issuewild ";"' in result.caa
    assert "issuewild" not in look(STEADY, rows("*.shop.example", 5, base=50)).caa and look(rows("shop.example", 5, maker="작은 인증 기관")).caa == ""


@pytest.mark.parametrize("text, maker", [("C=US, O=Let's Encrypt, CN=R12", "Let's Encrypt"), ('C=US, O="DigiCert, Inc.", CN=x', "DigiCert, Inc."), ("CN=사내 인증서", "사내 인증서"), ("", "모름")])
def test_maker(text, maker):
    assert maker_of(text) == maker


@pytest.mark.parametrize("name, root", [("www.shop.co.kr", "shop.co.kr"), ("shop.co.kr", "shop.co.kr"), ("*.a.shop.example", "shop.example"), ("shop.kr", "shop.kr"), ("www.shop.kr", "shop.kr")])
def test_root(name, root):
    assert root_of(name) == root


def test_cert_spotter_and_old_shapes():
    spotter = json.dumps([{"id": "1", "dns_names": ["admin.shop.example"], "issuer": {"friendly_name": "Sectigo", "name": "C=GB"}, "not_before": "2026-12-03T00:00:00Z", "not_after": "2027-06-19T23:59:59Z"}])
    result = look_ctlog(spotter, NOW)
    assert is_ctlog(spotter) and result.rows[0][2] == "Sectigo" and [f.title for f in result.findings] == [STAFF]
    old = json.dumps([{"issuer_ca_id": 16418, "issuer_name": "C=US, O=Let's Encrypt, CN=Let's Encrypt Authority X3", "name_value": "a.shop.example", "min_cert_id": 1, "not_before": "2018-02-08T15:47:39"}])
    assert is_ctlog(old) and look_ctlog(old, NOW).rows[0][4] == "모름" and any("not_after" in n for n in look_ctlog(old, NOW).notes)


def test_times_are_shown_in_korea():
    assert look([entry(1, ["shop.example"], "2026-12-20T18:00:00", 64)]).rows[0][3] == "2027-02-23"


def test_page(client):  # noqa: F811
    page = send(client, "/tools/ctlog", sample="1").get_data(as_text=True)
    assert ODD in page and GAP in page and STOPPED in page and "letsencrypt.org" in page and "찾지 못했습니다" in send(client, "/tools/ctlog", text="<html>502</html>").get_data(as_text=True)
    assert tool_for_text(sample_ctlog()) == "ctlog_tool" == tool_for_file("certs.json", sample_ctlog().encode())


@pytest.mark.parametrize("text", ["", "안녕", "[]", '{"not_before": "2026-01-01"}', '[{"not_before": "x", "issuer_name": "y"}]', '[{"not_before": "2026-01-01T00:00:00", "issuer_name": "O=a", "name_value": "kim@shop.example"}]'])
def test_other_text(text):
    assert not is_ctlog(text)


@pytest.mark.parametrize("each", [{"name_value": 3}, {"issuer_name": None}, {"dns_names": [None, 3, {}]}, {"issuer": {"name": 5}}, {"not_after": "어제"}, {"entry_timestamp": 7}, {"result_count": "많이"}, {"serial_number": [1]}])
def test_odd_shapes(each):
    try:
        look([STEADY[0] | each, STEADY[1]])
    except ValueError as exc:
        assert "찾지 못했습니다" in str(exc)


def test_nothing_explodes():
    for name, rule in vars(ctlog_tool).items():
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, name
    start = time.time()
    wide = rows([f"s{i}.shop.example" for i in range(100)], *range(300, 0, -3))
    for text in (write(wide), write([e | {"serial_number": str(i)} for i, e in enumerate(STEADY * 1500)]), '"not_before""issuer_name"' + "[" * 90000, '[{"not_before": "2026-01-01T00:00:00", "issuer_name": "' + "O=," * 60000 + '", "name_value": "' + "a-" * 60000 + '.kr"}]', write([STEADY[0] | {"name_value": "a." * 90000}])):
        try:
            look_ctlog(text, NOW)
        except ValueError:
            pass
        is_ctlog(text)
    assert time.time() - start < 12


# ---- 루비와 러스트 ----


@pytest.mark.parametrize("row, want", [
    ("Regexp.new(params[:r])", {"redos"}), ("Regexp.new(params[:r].to_s, Regexp::IGNORECASE)", {"redos"}), ("Regexp.new(Regexp.escape(params[:r]))", set()), ('Regexp.new("^#{name}$")', set()),
    ("@user.update(params[:user].to_unsafe_h)", {"mass"}), ("User.create!(params.to_unsafe_h)", {"mass"}), ("User.new(params.to_unsafe_h.slice(:name))", set()), ("log(params[:user].to_unsafe_h)", set()),
])
def test_ruby(row, want):
    assert {i.key for i in check_code(f"class A < ApplicationController\n  def a\n    {row}\n  end\nend\n", lang="ruby").issues} == want


@pytest.mark.parametrize("row, want", [
    ("b.push(&q.name);", {"sqli"}), ('b.push(" WHERE n = ").push(&q.name);', {"sqli"}), ('b.push(" WHERE n = ").push_bind(&q.name);', set()), ('b.push(" LIMIT 5");', set()), ("names.push(q.name.clone());", set()),
    ('let mut s = b.separated(", ");\n    s.push(&q.name);', {"sqli"}), ('let mut s = b.separated(", ");\n    s.push_bind(&q.name);', set()), ('let way = if q.name == "new" { "DESC" } else { "ASC" };\n    b.push(way);', set()),
])
def test_rust_query_builder(row, want):
    code = f'async fn a(Query(q): Query<Q>, State(db): State<Pool>) -> impl IntoResponse {{\n    let mut names = Vec::new();\n    let mut b: QueryBuilder<Postgres> = QueryBuilder::new("SELECT * FROM a");\n    {row}\n    b.build().fetch_all(&db).await\n}}\n'
    assert {i.key for i in check_code(code, lang="rust").issues} == want
