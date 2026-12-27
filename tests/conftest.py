import threading
import urllib.parse
import urllib.request

import pytest
from werkzeug.serving import make_server

from lab.app import create_app


@pytest.fixture
def live_server():
    """점검 기능은 실제로 HTTP 요청을 보내므로, 테스트용 서버를 잠깐 띄운다."""
    server = make_server("127.0.0.1", 0, create_app(progress_path=None), threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()


def client_get(url, params, timeout=5):
    full = f"{url}?{urllib.parse.urlencode(params)}"
    with urllib.request.urlopen(full, timeout=timeout) as resp:  # noqa: S310
        return resp.read().decode("utf-8", "replace")
