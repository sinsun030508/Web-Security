import argparse

from lab.app import create_app

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="python -m lab")
    parser.add_argument("--https", action="store_true", help="임시 인증서로 HTTPS(5443번 포트) 실행")
    https = parser.parse_args().https
    # 일부러 취약하게 만든 사이트이므로 내 컴퓨터(127.0.0.1)에서만 접속되게 한다.
    create_app(https=https).run(
        host="127.0.0.1",
        port=5443 if https else 5000,
        ssl_context="adhoc" if https else None,
    )
