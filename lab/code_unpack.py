"""올린 압축을 크기를 재지 않고 푸는 곳(unpackall)을 찾는다. 몇 KB짜리 파일이 수십 GB로 풀릴 수 있다(압축 폭탄).

파일 어딘가에서 올린 파일을 받고, 같은 함수 안에 풀린 크기를 재는 말이 없을 때만 알린다.
"""

import re

from lab.code_shared import NOTE
from lab.code_unzip import around

UPLOAD = {
    "python": r"\brequest\.(?:files|FILES|data|stream|body)\b|\bUploadFile\b|\brequest\.get_data\(", "js": r"\breq(?:uest)?\.(?:files?|body)\b|\bmulter\(|\bformData\(\)", "go": r"\.FormFile\(|\.MultipartReader\(|\.MultipartForm\b|\br\.Body\b",
    "java": r"\bMultipartFile\b|@RequestBody\b|\.getPart\(|\.getInputStream\(\)[^\n]{0,20}request|\brequest\.getInputStream\(", "kotlin": r"\bMultipartFile\b|\breceiveMultipart\(|\breceiveStream\(|@RequestBody\b", "cs": r"\bIFormFile\b|\bRequest\.(?:Body|Form\.Files)\b", "php": r"\$_FILES\b|\$request->file\(|php://input",
}
OPENS = {  # 압축을 다루는 함수인지
    "go": r"\bzip\.(?:NewReader|OpenReader|File|ReadCloser|Reader)\b|\bgzip\.NewReader\(|\btar\.NewReader\(", "java": r"\bZip(?:InputStream|File)\b|\bGZIPInputStream\b", "kotlin": r"\bZip(?:InputStream|File)\b|\bGZIPInputStream\b", "cs": r"\bZipArchive\b|\bZipFile\.|\bGZipStream\b",
}
UNPACKS = {
    "python": r"\.extractall\(|\bshutil\.unpack_archive\(|\b(?:gzip|zlib|bz2|lzma)\.decompress\([^,\n]{0,200}\)|\b(?:zf?|zip\w{0,20}|\w{0,20}(?i:archive))\.(?:read|extract)\(\s?[\w.]{1,40}\s?[,)]", "js": r"\.extractAllTo(?:Async)?\(|\b\w{1,40}\.getData\(\)|\bzlib\.(?:gunzip|unzip|inflate|inflateRaw|brotliDecompress)(?:Sync)?\([^,\n]{0,200}[,)]",
    "go": r"\bio\.(?:Copy|ReadAll)\(|\b\w{1,20}\.ReadFrom\(", "java": r"\.transferTo\(|\.readAllBytes\(\)|\bFiles\.copy\(|\bIOUtils\.(?:copy|toByteArray)\(|\bStreamUtils\.copy\(", "kotlin": r"\.copyTo\(|\.readBytes\(\)|\.readAllBytes\(\)|\bFiles\.copy\(", "cs": r"\.ExtractToFile\(|\.ExtractToDirectory\(|\.CopyTo(?:Async)?\(",
    "php": r"->extractTo\(|->getFrom(?:Index|Name)\(\s?[^,\n]{1,60}\)|\bgz(?:uncompress|decode|inflate)\(\s?[^,\n]{1,120}\)",
}
MEASURED = re.compile(r"\bfile_size\b|\bmax_length\b|\bmaxOutputLength\b|\bLimit(?:Reader|edReader)\b|\bCopyN\b|\bMaxBytesReader\b|\bUncompressedSize(?:64)?\b|\bgetSize\(\)|\bentry\.size\b|\b\w{0,20}[eE]ntry\.Length\b|\buncompressedSize\b|\bheader\.size\b|\bstat(?:Index|Name)\(|\bBoundedInputStream\b|(?i:total|sum|left|written|unpacked|bomb|budget)\w{0,20}\s{0,2}(?:>|<|\+=|-=)|\b\w{0,20}(?i:max|limit)\w{0,20}(?i:unzip|unpack|extract|entry|total)\w{0,20}\b")
TAKES = re.compile(r"\b(\w{1,60})\.(?:read|extract|extractall)\(")
BOX = re.compile(r"\b(?:zipfile\.)?ZipFile\([^\n]{0,200}\)\s?as\s(\w{1,60})\s?:|\b(\w{1,60})\s?=\s?(?:zipfile\.)?ZipFile\(")
LANGS = set(UPLOAD)
UPLOAD, OPENS, UNPACKS = ({lang: re.compile(p) for lang, p in table.items()} for table in (UPLOAD, OPENS, UNPACKS))


def add_unpacks(text, out):
    lang = out.lang
    if not UPLOAD[lang].search(text) or lang in OPENS and not OPENS[lang].search(text):
        return
    if lang == "python" and not re.search(r"\b(?:zipfile|tarfile|unpack_archive|gzip|zlib|bz2|lzma)\b", text):
        return
    boxes = {m[1] or m[2] for m in BOX.finditer(text)} if lang == "python" else set()
    rows = text.split("\n")
    for no, row in enumerate(rows):
        if len(row) > 1000 or NOTE.match(row) or not UNPACKS[lang].search(row) and not any(m[1] in boxes for m in TAKES.finditer(row)):
            continue
        body = around(rows, no + 1)
        if lang == "cs" and (m := re.search(r"(\w{1,60})\.CopyTo", row)) and re.search(rf"\bIFormFile\s{m[1]}\b", text):  # 올린 파일을 그대로 옮기는 줄
            continue
        if not MEASURED.search(body) and (lang not in OPENS or OPENS[lang].search(body)):
            out.add("unpackall", no + 1, "중간", unsure=True)
