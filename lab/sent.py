"""붙여 넣은 글이나 올린 글 파일을 읽는다. 파일은 저장하지 않는다."""

from flask import request


def decoded(data):
    """파일의 바이트를 글로. Windows PowerShell의 `>`는 UTF-16으로 적고, 애니데스크는 표시(BOM)도 없이 UTF-16으로 적는다."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    head = data[:400]
    if len(head) > 8 and head[1::2].count(0) > len(head) * 0.45 and not head[::2].count(0):
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8-sig", "replace")


def sent_text(name="text"):
    """파일을 올렸으면 그 내용, 아니면 붙여 넣은 글."""
    upload = request.files.get("file")
    if not (upload and upload.filename):
        return request.form.get(name, "")
    return decoded(upload.read())
