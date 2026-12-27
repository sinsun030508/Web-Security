"""배포할 스크립트와 함께 소스맵까지 공개하는 빌드 설정(srcmap)을 찾는다. Next.js, Vite, webpack."""

import re

from lab.code_shared import NOTE

LANGS = {"js"}
NEXT = re.compile(r"\bproductionBrowserSourceMaps\s{0,3}:\s{0,3}true\b")
VITE = re.compile(r"[\"'](?:vite|vitest/config|@sveltejs/kit/vite)[\"']")
VITE_ON = re.compile(r"\bsourcemap\s{0,3}:\s{0,3}(?:true\b|[\"']inline[\"'])")
# 라이브러리나 서버, 확장 프로그램을 만드는 설정에서는 소스맵이 웹에 놓이지 않는다
NOT_WEB = re.compile(r"\blib\s{0,3}:\s{0,3}\{|\bssr\s{0,3}:\s{0,3}(?:true|[\"'])|\bformats?\s{0,3}:\s{0,3}(?:\[|[\"'](?:cjs|es|esm|umd)[\"'])|\blibrary(?:Target)?\s{0,3}:|\btarget\s{0,3}:\s{0,3}[\"'](?:node|electron|async-node|webworker)|externals?Presets|vscode|electron|chrome-extension|web-ext|\bcrx\b|manifest_version|tauri", re.I)
PACK = re.compile(r"[\"']webpack[\"']|\bmodule\.exports\b|\bwebpack\b|@rspack/")
PACK_MODE = re.compile(r"\bmode\s{0,3}:\s{0,3}[\"']production[\"']")
# source-map, cheap-module-source-map, inline-source-map. hidden-과 nosources-, eval-은 아니다
PACK_ON = re.compile(r"\bdevtool\s{0,3}:\s{0,3}[\"'](?:inline-)?(?:cheap-)?(?:module-)?source-map[\"']|\bdevtool\s{0,3}:\s{0,3}(?:is_?prod\w{0,10}|prod(?:uction)?)\s{0,3}\?\s{0,3}[\"'](?:inline-)?(?:cheap-)?(?:module-)?source-map[\"']", re.I)
# 올린 뒤에 지우거나, 서버가 막는 설정
CLEARED = re.compile(r"filesToDeleteAfterUpload|deleteSourcemapsAfterUpload|deleteAfterUpload|delete_?source_?maps?|\bunlink\w{0,6}\([^\n]{0,80}\.map|\brimraf\b[^\n]{0,80}\.map", re.I)


def near_production(rows, no):
    """한 파일에 개발용과 배포용 설정이 함께 있으면, 가장 가까운 mode를 따른다."""
    modes = [(abs(n - no), m[1]) for n, r in enumerate(rows, 1) if len(r) <= 1000 and (m := re.search(r"\bmode\s{0,3}:\s{0,3}[\"'](\w{1,20})[\"']", r))]
    return not modes or min(modes)[1] == "production"


def add_srcmap(text, out):
    if len(text) > 100_000 or CLEARED.search(text):
        return
    rule = None
    if NEXT.search(text):
        rule = NEXT
    elif NOT_WEB.search(text):
        return
    elif VITE.search(text) and "defineConfig" in text:
        rule = VITE_ON
    elif PACK_ON.search(text) and PACK.search(text) and (PACK_MODE.search(text) or "?" in PACK_ON.search(text)[0]) and re.search(r"\bentry\b|\boutput\b|\bmerge\(", text):
        rule = PACK_ON
    if rule is None:
        return
    for no, row in enumerate(out.rows, 1):
        if len(row) <= 1000 and not NOTE.match(row) and rule.search(row):
            if rule is PACK_ON and "?" not in row and not near_production(out.rows, no):
                continue
            out.add("srcmap", no, "낮음")
            return
