"""내보내는 엑셀에서 개인정보나 원가가 든 시트와 열을 빼지 않고 숨기기만 하는 곳을 찾는다.

숨긴 시트는 받은 사람이 단추 하나로 다시 편다. 고르는 칸(드롭다운)의 목록을 숨기는 것은 정상이라, 새면 안 되는 이름이 가까이 있을 때만 알린다.
"""

import re

LANGS = {"python", "js", "php", "java", "kotlin", "cs", "ruby", "go"}
BOOK = re.compile(r"(?i)openpyxl|xlsxwriter|exceljs|\bxlsx\b|phpspreadsheet|apache\.poi|epplus|officeopenxml|closedxml|npoi|axlsx|excelize|write_xlsx")
HIDE = {
    "python": re.compile(r"\.sheet_state[ \t]*=[ \t]*(?:[\"'](?:hidden|veryHidden)[\"']|\w+\.SHEETSTATE_\w+)|\]\.hidden[ \t]*=[ \t]*True|\b\w+\.(?:very_hidden|hide)\([ \t]*\)|\.set_(?:column|row)\([^\n]{1,200}[\"']hidden[\"'][ \t]*:[ \t]*(?:True|1)"),
    "js": re.compile(r"\.state[ \t]*=[ \t]*[\"'`](?:hidden|veryHidden)[\"'`]|\bstate[ \t]*:[ \t]*[\"'`](?:hidden|veryHidden)[\"'`]|\.get(?:Column|Row)\([^\n)]{1,80}\)\.hidden[ \t]*=[ \t]*true|\{[^{}\n]{0,200}\bkey[ \t]*:[^{}\n]{1,200}\bhidden[ \t]*:[ \t]*true|\.Sheets\[[^\n]{1,40}\]\.Hidden[ \t]*=[ \t]*[12]"),
    "php": re.compile(r"->setSheetState\([^\n)]{0,80}HIDDEN|->getColumnDimension\([^\n)]{1,60}\)[ \t]*->setVisible\([ \t]*false|->getRowDimension\([^\n)]{1,60}\)[ \t]*->setVisible\([ \t]*false"),
    "java": re.compile(r"\.setSheetHidden\([^\n]{1,80}true|\.setSheetVisibility\([^\n]{1,80}HIDDEN|\.setColumnHidden\([^\n]{1,80}true|\.setZeroHeight\([ \t]*true"),
    "cs": re.compile(r"\.Hidden[ \t]*=[ \t]*(?:eWorkSheetHidden\.(?:Hidden|VeryHidden)|true)|\.Visibility[ \t]*=[ \t]*XLWorksheetVisibility\.(?:Very)?Hidden|\bColumns?\([^\n)]{1,60}\)\.Hide\(|\.SetSheetHidden\([^\n]{1,80}(?:true|HIDDEN)|\.SetColumnHidden\([^\n]{1,80}true"),
    "ruby": re.compile(r"\badd_worksheet\([^\n]{0,120}\bstate:[ \t]*:(?:hidden|very_hidden)|\.state[ \t]*=[ \t]*:(?:hidden|very_hidden)|\.column_info\[[^\n]{1,40}\]\.hidden[ \t]*=[ \t]*true"),
    "go": re.compile(r"\.SetSheetVisible\([^\n]{1,80}\bfalse|\.SetColVisible\([^\n]{1,80}\bfalse|\.SetRowVisible\([^\n]{1,80}\bfalse"),
}
HIDE["kotlin"] = HIDE["java"]
PRIVATE = re.compile(r"(?i)(?<![a-z])(?:e?_?mail|phone|mobile|birth\w{0,10}|ssn|resident_?\w{0,10}|salary|salaries|wage|payroll|password|personal\w{0,10}|private\w{0,10}|raw(?:_?data)?|original|internal_?(?:note|memo|price)|costs?(?:_?price)?|unit_?cost|margin|customers?|patients?|employees?)(?![a-z])|주민|전화|생년|생일|메일|주소|급여|월급|연봉|원가|마진|원본|개인정보|명단|내부")
LISTS = re.compile(r"(?i)data_?validation|DataValidation|DVConstraint|드롭다운|drop_?down|createFormulaListConstraint|validation_?list|AddListValidation")
WORDS = re.compile(r"(?<=[a-z])(?=[A-Z])")
NOTE = re.compile(r"[ \t]*(?://|#|\*|/\*)")


def add_hides(text, out, lang):
    if not BOOK.search(text) or LISTS.search(text):
        return
    for m in list(HIDE[lang].finditer(text))[:200]:
        no = text.count("\n", 0, m.start()) + 1
        near = "\n".join(WORDS.sub("_", r[:500]) for r in out.rows[max(0, no - 6):no + 1])
        if not NOTE.match(out.rows[no - 1]) and PRIVATE.search(near):
            out.add("hidesheet", no, "중간", True)
