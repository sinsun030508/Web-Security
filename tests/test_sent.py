"""글을 붙여 넣는 도구에 파일을 올려도 읽는지. '무엇이든 살펴보기'가 파일을 그대로 넘긴다."""

import io

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab import mailserver_tool, nameserver_tool, share_tool, sudo_tool, unit_tool, windows_tool


@pytest.mark.parametrize("path, name, text, title", [
    ("/tools/mailserver", "main.cf", mailserver_tool.sample_mailserver(), "오픈 릴레이"), ("/tools/nameserver", "named.conf", nameserver_tool.sample_nameserver(), "오픈 리졸버"), ("/tools/share", "smb.conf", share_tool.sample_share(), "찾은 것"), ("/tools/sudo", "sudoers", sudo_tool.sample_sudo(), "찾은 것"), ("/tools/unit", "web.service", unit_tool.sample_unit(), "찾은 것"), ("/tools/windows", "result.txt", windows_tool.sample_windows(), "SMBv1"),
    ("/tools/firewall", "rules.v4", "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n", "dport 22 -j ACCEPT"),
])
def test_files_are_read(client, path, name, text, title):  # noqa: F811
    for coding in ("utf-8-sig", "utf-16"):
        page = send(client, path, file=(io.BytesIO(text.encode(coding)), name)).get_data(as_text=True)
        assert title in page and "찾지 못했습니다" not in page
        assert 'type="file"' in page and 'enctype="multipart/form-data"' in page
