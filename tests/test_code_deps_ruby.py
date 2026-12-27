"""루비 라이브러리 목록(Gemfile, Gemfile.lock) 검사."""

import time

import pytest

from lab.code_check import check_code, guess_lang
from lab.code_deps_ruby import KNOWN
from lab.deep import TOPICS

HEAD = 'source "https://rubygems.org"\n'
HIGH, MID, LOW = "높음", "중간", "낮음"


def found(body, name="Gemfile"):
    result = check_code(body, name)
    assert result.lang == "deps" and not result.error
    return [(i.severity, i.title, i.line) for i in result.issues]


@pytest.mark.parametrize("row, expected", [
    ('gem "rails", "8.0.2"', (HIGH, "알려진 취약점이 있는 버전: rails 8.0.2")),
    ('gem "rails", "~> 8.0.2"', (LOW, "알려진 취약점이 있는 버전: rails ~> 8.0.2")),
    ('gem "rails", "~> 7.1.0"', (HIGH, "알려진 취약점이 있는 버전: rails ~> 7.1.0")),
    ("gem 'puma', '~> 6.0', '>= 6.3.1'", None),
    ("gem 'puma', '>= 5.0', '< 6'", (LOW, "알려진 취약점이 있는 버전: puma >= 5.0, < 6")),
    ('gem "rack", "= 3.1.21"', None),
    ('gem "jwt"', (LOW, "버전을 정하지 않음: jwt")),
    ('gem "jwt", ">= 2.0"', (LOW, "버전을 정하지 않음: jwt")),
    ('gem "jwt", "~> 3.2", require: false', None),
    ('gem "rest-client", "1.6.13"', (HIGH, "악성 코드가 들어 있던 버전: rest-client 1.6.13")),
    ('gem "nokogirl", "~> 1.19"', (MID, "이름이 비슷한 다른 패키지일 수 있음: nokogirl")),
    ('gem "shop", git: "https://git.shop.example/shop.git", branch: "main"', (MID, "바뀔 수 있는 Git 주소에서 설치함")),
    ('gem "shop", :github => "shop/shop"', (MID, "바뀔 수 있는 Git 주소에서 설치함")),
    ('gem "shop", github: "shop/shop", ref: "' + "a1" * 20 + '"', None),
    ('gem "shop", git: "git://git.shop.example/shop.git"', (HIGH, "암호화하지 않은 주소에서 설치함")),
    ('gem "shop", path: "../shop"', None),
    ('source "http://gems.shop.example" do\n  gem "shop", "1.0"\nend', (HIGH, "암호화하지 않은 주소에서 설치함")),
    ('source "https://gems.shop.example" do\n  gem "shop", "1.0"\nend', None),
    ('source "https://gems.shop.example"', (MID, "두 저장소에서 함께 찾음")),
    ('# gem "jwt"', None),
])
def test_gemfile(row, expected):
    assert found(HEAD + row) == ([(*expected, 2)] if expected else [])


def test_lock_file_has_exact_versions():
    lock = """GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.0-x86_64-linux)
      racc (~> 1.4)
    nokogiri (1.16.0-arm64-darwin)
      racc (~> 1.4)
    racc (1.8.1)
    rack (3.2.6)

PLATFORMS
  ruby

DEPENDENCIES
  nokogiri
"""
    assert found(lock, "Gemfile.lock") == [(HIGH, "알려진 취약점이 있는 버전: nokogiri 1.16.0", 4)]
    assert found(lock.replace("https", "http").replace("1.16.0", "1.19.3"), "Gemfile.lock") == [(HIGH, "암호화하지 않은 주소에서 설치함", 2)]
    assert guess_lang(lock) == guess_lang(HEAD + 'gem "jwt"') == "deps"
    assert guess_lang('require "json"\nclass A\n  def b\n    gem "c"\n  end\nend') == "ruby"


def test_secret_in_source_is_hidden():
    result = check_code('source "https://ci:Zq7CanaryX9k2@gems.shop.example"\n', "Gemfile")
    assert [i.title for i in result.issues] == ["비밀 값을 코드에 적음"] and "Zq7CanaryX9k2" not in str(result)


def test_table_and_large_files():
    assert all(row[5] in TOPICS for rows in KNOWN.values() for row in rows)
    began = time.perf_counter()
    for part in ('gem "a"', 'gem "a", "~> 1.', "source ", 'gem "', "a: 'b', ", "GEM\n  remote: ", "    a (1.0)\n", "~> 1, "):
        for name in ("Gemfile", "Gemfile.lock"):
            check_code(HEAD + part * (200_000 // len(part)), name)
            check_code(HEAD + (part + "\n") * (200_000 // len(part) // 4), name)
        guess_lang(part * (200_000 // len(part)))
    assert time.perf_counter() - began < 15
