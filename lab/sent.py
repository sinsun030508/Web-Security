"""붙여 넣은 글이나 올린 글 파일을 읽는다. 파일은 저장하지 않는다."""

from flask import request


def sent_text(name="text"):
    """파일을 올렸으면 그 내용, 아니면 붙여 넣은 글. Windows PowerShell의 `>`는 UTF-16으로 적는다."""
    upload = request.files.get("file")
    if not (upload and upload.filename):
        return request.form.get(name, "")
    data = upload.read()
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
