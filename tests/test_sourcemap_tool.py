"""소스맵 살펴보기, 소스맵을 함께 배포하는 빌드 설정 검사."""

import base64
import json

import pytest

from lab.any_tool import tool_for_file, tool_for_text
from lab.app import create_app
from lab.case_study135 import MAP
from lab.code_base import HELP
from lab.code_check import check_code
from lab.key_tool import letters
from lab.sourcemap_tool import SAMPLES, is_sourcemap, look_sourcemap, made_map, masked, tidy


def told(text):
    looked = look_sourcemap(text)
    return [(f.severity, f.title) for f in looked.findings], looked


def test_shop_sample():
    found, looked = told(SAMPLES["shop"][1])
    assert found == [("중간", "줄이기 전의 소스 3개가 그대로 보임"), ("중간", "안에서만 쓰는 주소가 보임"), ("중간", "빈틈을 알려 주는 주석"), ("낮음", "아직 알리지 않은 화면이나 관리 화면의 이름이 보임")]
    assert looked.packages == ["react", "axios"] and looked.facts[1] == ("라이브러리 파일", "3개")


def test_server_code_and_names_only():
    found, _looked = told(SAMPLES["server"][1])
    assert found[0] == ("높음", "서버에서만 돌아야 할 코드가 브라우저로 나감") and ("낮음", "만든 사람의 컴퓨터 경로가 남음") in found
    found, looked = told(SAMPLES["names"][1])
    assert found == [] and looked.facts[2][1] == "들어 있지 않음(이름만)"


def test_secret_in_the_source():
    key = "sk_live_" + letters(24, 5)
    found, looked = told(made_map({"src/pay.js": f'const stripe = "{key}";\nconst apiSecret = "{letters(30, 6)}";\n'}))
    assert found[0] == ("높음", "소스에 비밀 값이 적혀 있음") and key not in str(looked) and letters(30, 6) not in str(looked)
    # 라이브러리에 든 값과, 비밀번호라는 낱말만 든 이름은 아니다
    calm = made_map({"node_modules/pay/index.js": f'const stripe = "{key}";', "src/errors.js": 'const MISSING_PASSWORD = "missing-password";\nconst RESET_PASSWORD = "/v1/accounts:resetPassword";\n'})
    assert [t for s, t in told(calm)[0] if s == "높음"] == []


def test_inline_and_linked():
    packed = base64.b64encode(SAMPLES["shop"][1].encode()).decode()
    script = f"!function(){{}}();\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{packed}"
    found, looked = told(script)
    assert len(found) == 4 and "안에" in looked.notes[0]
    found, looked = told("!function(){}();\n//# sourceMappingURL=app.3f.js.map\n")
    assert found == [("낮음", "스크립트에 소스맵의 이름이 적혀 있음")] and looked.linked == "app.3f.js.map"
    with pytest.raises(ValueError, match="좋은 상태"):
        look_sourcemap("!function(){}();")


def test_sections_and_guard_line():
    inner = json.loads(SAMPLES["shop"][1])
    joined = json.dumps({"version": 3, "file": "a.js", "sections": [{"offset": {"line": 0, "column": 0}, "map": inner}, {"offset": {"line": 9, "column": 0}, "map": inner}]})
    assert told(joined)[1].facts == told(SAMPLES["shop"][1])[1].facts
    assert told(")]}'\n" + SAMPLES["shop"][1])[1].facts == told(SAMPLES["shop"][1])[1].facts


def test_small_parts():
    assert [tidy(p) for p in ("webpack://shop/./src/a.js", "webpack:///./src/a.vue?1f2e", "turbopack:///[project]/app/a.tsx", "../src/a.ts")] == ["src/a.js", "src/a.vue", "app/a.tsx", "../src/a.ts"]
    assert "hunter22" not in masked("임시로 비밀번호는 hunter22 로 우회") and masked("TODO: 권한 확인") == "TODO: 권한 확인"


def test_routing_and_page():
    for text in (*(s[1] for s in SAMPLES.values()), MAP):
        assert is_sourcemap(text) and tool_for_text(text) == "sourcemap_tool" and tool_for_file("app.js.map", text.encode()) == "sourcemap_tool"
    for text in ('{"version": 3, "services": {}}', "", '{"sources": []}'):
        assert not is_sourcemap(text)
    client = create_app(progress_path=None).test_client()
    token = client.get("/tools/sourcemap").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    page = client.post("/tools/sourcemap", data={"csrf_token": token, "text": MAP}).get_data(as_text=True)
    assert "partnerCoupon.js" in page and "서버에서 확인 안 함" in page


def hits(code):
    return [i.line for i in check_code(code, lang="js").issues if i.key == "srcmap"]


WEBPACK = 'module.exports = {\n  mode: "production",\n  entry: "./a.js",\n  devtool: "source-map",\n};\n'
VITE = 'import { defineConfig } from "vite";\nexport default defineConfig({\n  build: { sourcemap: true },\n});\n'


def test_configs_that_publish_maps():
    assert hits(WEBPACK) == [4] and hits(VITE) == [3]
    assert hits("module.exports = {\n  productionBrowserSourceMaps: true,\n};\n") == [2]
    assert hits(WEBPACK.replace('"production"', "argv.mode").replace('"source-map"', 'isProduction ? "source-map" : "eval"')) == [4]


def test_configs_that_do_not():
    for change in (('"source-map"', '"hidden-source-map"'), ('"source-map"', '"nosources-source-map"'), ('"source-map"', "false"), ('"production"', '"development"'), ('entry:', 'target: "node", entry:')):
        assert hits(WEBPACK.replace(*change)) == []
    for change in (("true", '"hidden"'), ("sourcemap: true", 'lib: { entry: "a.ts" }, sourcemap: true'), ("sourcemap: true", "sourcemap: false")):
        assert hits(VITE.replace(*change)) == []
    assert hits(HELP["srcmap"][4]["js"]) == []
