"""받은 글을 그대로 넣은 HTML을 서버에서 PDF나 그림으로 바꾸는 곳을 찾는다.

바꾸는 프로그램은 서버 안에서 도는 브라우저와 같다. 글에 `<iframe src="file:///etc/passwd">`가 있으면 서버의 파일이 PDF에 찍혀 나온다.
"""

import re

from lab.code_openany import before

LANGS = {"python", "js", "php", "java", "kotlin", "ruby", "go", "cs"}
MAKE = {
    "python": re.compile(r"\b(?:pdfkit\.from_string|imgkit\.from_string|(?:weasyprint\.)?HTML[ \t]*\([ \t\n]{0,40}string[ \t]*=|pisa\.(?:CreatePDF|pisaDocument)|page\.set_content)[ \t]*\(?[ \t\n]{0,40}([^\n]{1,400})"),
    "js": re.compile(r"\b(?:page\.setContent|pdf\.create|wkhtmltopdf|htmlToPdf|html_to_pdf\.generatePdf|pdf\.generatePdf|nodeHtmlToImage)[ \t]*\([ \t\n]{0,40}([^\n]{1,400})"),
    "php": re.compile(r"->(?:load_?html|writeHTML|getOutputFromHtml|generateFromHtml)[ \t]*\([ \t\n]{0,40}([^\n]{1,400})", re.I),
    "java": re.compile(r"\b(?:HtmlConverter\.convertToPdf|\w{1,30}\.(?:withHtmlContent|setDocumentFromString|parseXHtml))[ \t]*\([ \t\n]{0,40}([^\n]{1,400})"),
    "ruby": re.compile(r"\b(?:PDFKit\.new|IMGKit\.new|Grover\.new|\w{0,30}\.?pdf_from_string)[ \t(]{1,5}([^\n]{1,400})"),
    "go": re.compile(r"\b(?:wkhtmltopdf\.NewPageReader[ \t]*\([ \t]*(?:strings|bytes)\.New(?:Reader|BufferString)|page\.SetDocumentContent)[ \t]*\(([^\n]{1,400})"),
    "cs": re.compile(r"\b(?:SetContentAsync|RenderHtmlAsPdf(?:Async)?|ConvertHtmlString|HtmlConverter\.ConvertToPdf|PdfGenerator\.GeneratePdf)[ \t]*\([ \t\n]{0,40}([^\n]{1,400})|\bHtmlContent[ \t]*=[ \t]*([^\n]{1,400})"),
}
MAKE["kotlin"] = MAKE["java"]
FROM = {
    "python": r"\brequest\.(?:form|args|json|values|get_json|POST|GET|data)\b",
    "js": r"\breq(?:uest)?\.(?:body|query|params)\b|\bctx\.(?:request\.body|query)\b|\bsearchParams\b|\brequest\.json\(",
    "php": r"\$_(?:GET|POST|REQUEST)\b|\$request->(?:input|get|post|query|all|string|validated|\w{1,30}\b(?!\())",
    "java": r"\.getParameter\(", "ruby": r"\bparams\b", "go": r"\.(?:FormValue|PostFormValue)\(|\.URL\.Query\(\)|\bc\.(?:Query|PostForm|FormValue)\(", "cs": r"\bRequest\.(?:Form|Query)\b",
}
FROM["kotlin"] = FROM["java"]
FROM = {lang: re.compile(sign) for lang, sign in FROM.items()}
TAKEN = {"java": re.compile(r"@Request(?:Param|Body)(?:\([^)\n]{0,100}\))?[ \t]+(?:final[ \t]+)?\w[\w<>, ]{0,60}[ \t](\w{1,40})[ \t]*[,)]"), "kotlin": re.compile(r"@Request(?:Param|Body)(?:\([^)\n]{0,100}\))?[ \t]+(\w{1,40})[ \t]*:"), "cs": re.compile(r"\[From(?:Body|Form|Query)\][ \t]*\w[\w<>?]{0,60}[ \t]+(\w{1,40})")}
SAFE = re.compile(r"(?i)escape|saniti[sz]e|purif|htmlspecialchars|htmlentities|strip_?tags|\be\(|\bh[ \t(]|encode|bleach|render|template|\bview\(|forhtml|\bint\(|\(int\)|intval|parseint|\bnumber\(|to_i\b|\.length\b|markup|\.id\b|toFixed|number_format|jsonify")
SET = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var|val|final|string|String)[ \t]+)?(?:\{[ \t]*([\w, \t:]{1,200}?)[ \t]*\}|\$?([A-Za-z_]\w*)(?:[ \t]*,[ \t]*\w+)?)(?:[ \t]*:[ \t]*\w{1,40})?[ \t]*(?<![=!<>:])(?::=|\+=|\.=|=)(?![=>])[ \t]*")
WORD = re.compile(r"(?<![\w.\"'])\$?([A-Za-z_]\w*)")
QUOTED = re.compile(r"\"(?:\\.|[^\"\\\n]){0,2000}\"|'(?:\\.|[^'\\\n]){0,2000}'")
NOTE = re.compile(r"[ \t]*(?://|#|\*|/\*)")


def value_at(text, at):
    """그 자리에서 시작하는 값. 여러 줄에 걸친 글도 닫는 따옴표까지 읽는다."""
    row = text[at:at + 2000].split("\n", 1)[0]
    for mark in ('"""', "'''", "`"):
        spot = row.find(mark)
        if 0 <= spot < 40 and (end := text.find(mark, at + spot + len(mark))) >= 0:
            return text[at:min(end + len(mark), at + 20_000)]
    if m := re.match(r"<<[~-]?['\"]?(\w{2,20})", row):
        end = re.search(rf"\n[ \t]*{m[1]}\b", text[at:at + 20_000])
        return text[at:at + (end.end() if end else len(row))]
    lines, out = text[at:at + 6000].split("\n"), []
    for line in lines[:40]:  # 더하기나 점으로 이어지는 줄
        out.append(line)
        if not re.search(r"(?:[+.(,\\]|\|\|)[ \t]*$", line) and not re.match(r"[ \t]*[+.]", lines[len(out)] if len(out) < len(lines) else ""):
            break
    return "\n".join(out)


def pieces(value, lang):
    """글에 끼워 넣거나 이어 붙인 식들."""
    if lang == "js":
        inner = re.findall(r"\$\{([^{}]{1,300})\}", value)
        return inner + re.split(r"\+", QUOTED.sub(" ", re.sub(r"`[^`]*`", " ", value)))
    if lang == "ruby":
        inner = re.findall(r"#\{([^{}]{1,300})\}", value)
        return inner + ([] if value.startswith("<<") else re.split(r"\+", QUOTED.sub(" ", value)))
    if lang == "php":
        inner = re.findall(r"(\$\w+(?:->\w+(?:\(\))?|\[[^\]\n]{1,40}\])?)", " ".join(re.findall(r"\"(?:\\.|[^\"\\]){0,5000}\"", value)) if not value.startswith("<<") else value)
        return inner + ([] if value.startswith("<<") else re.split(r"(?<!\d)\.(?!\d)", QUOTED.sub(" ", value)))
    if lang in ("python", "cs", "kotlin"):
        inner = re.findall(r"\$?\{([^{}\n]{1,300})\}", value) if re.search(r"\b[rR]?[fF][rR]?[\"']|\$@?\"|\$\{|\$\"", value) else []
        inner += re.findall(r"\$([a-z]\w*)", value) if lang == "kotlin" else []
        bare = re.sub(r"(\"\"\"|''').*?\1", " ", value, flags=re.S)
        return inner + re.split(r"[+%]", QUOTED.sub(" ", bare))
    return re.split(r"\+", QUOTED.sub(" ", value))


def add_pages(text, out, lang):
    found = list(MAKE[lang].finditer(text))[:50]
    if not found or not (FROM[lang].search(text) or lang in TAKEN and TAKEN[lang].search(text)):
        return
    for m in found:
        no = text.count("\n", 0, m.start()) + 1
        if NOTE.match(out.rows[no - 1]):
            continue
        near = before(out.rows, no)
        raw = set(TAKEN[lang].findall(near)) if lang in TAKEN else set()
        rows = [([w.split(":")[-1].strip() for w in (s[1] or s[2]).split(",")], value_at(near, s.end())) for s in SET.finditer(near)]

        def dirty(value):
            return any(not SAFE.search(p) and (FROM[lang].search(p) or raw & set(WORD.findall(p))) for p in pieces(value, lang))
        for _ in range(3):
            for names, value in rows:
                if dirty(value):
                    raw.update(names)
        if dirty(value_at(text, m.start(1) if m[1] is not None else m.start(2))):
            out.add("pdfhtml", no, "높음")
