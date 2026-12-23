"""실습용 데이터베이스. 메모리에만 있어서 서버를 다시 켜면 처음 상태로 돌아간다."""

import sqlite3

from werkzeug.security import generate_password_hash

# 실습용 가짜 계정: (아이디, 비밀번호)
ACCOUNTS = [("admin", "S3cret-admin!"), ("alice", "alice-pass")]
# (이름, 공개 여부)
PRODUCTS = [("노트북", 1), ("키보드", 1), ("마우스", 1), ("모니터", 1), ("미공개 신제품", 0)]


def create_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE users_plain (username TEXT PRIMARY KEY, password TEXT);
        CREATE TABLE users_hashed (username TEXT PRIMARY KEY, password_hash TEXT);
        CREATE TABLE products (name TEXT, public INTEGER);
        CREATE TABLE posts (board TEXT, body TEXT);
        """
    )
    db.executemany("INSERT INTO users_plain VALUES (?, ?)", ACCOUNTS)
    db.executemany(
        "INSERT INTO users_hashed VALUES (?, ?)",
        [(name, generate_password_hash(password)) for name, password in ACCOUNTS],
    )
    db.executemany("INSERT INTO products VALUES (?, ?)", PRODUCTS)
    db.commit()
    return db
