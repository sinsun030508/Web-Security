from lab.app import create_app

if __name__ == "__main__":
    # 일부러 취약하게 만든 사이트이므로 내 컴퓨터(127.0.0.1)에서만 접속되게 한다.
    create_app().run(host="127.0.0.1", port=5000)
