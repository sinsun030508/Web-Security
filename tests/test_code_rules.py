"""Firebase 규칙 검사."""

import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code

HEAD = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
STORAGE = "service firebase.storage {\n  match /b/{bucket}/o {\n"


def found(text, name="firestore.rules"):
    result = check_code(text, name)
    assert not result.error and result.lang == "rules"
    return [(i.key, i.severity) for i in result.issues]


@pytest.mark.parametrize("path, rule, key, severity", [
    ("/users/{id}", "allow read, write;", "rulesopen", "높음"), ("/users/{id}", "allow read: if true;", "rulesopen", "중간"), ("/products/{id}", "allow read: if true;", "", ""),
    ("/inquiries/{id}", "allow create: if true;", "rulesopen", "낮음"), ("/{document=**}", "allow read: if (true);", "rulesopen", "높음"),
    ("/posts/{id}", "allow update: if request.auth != null;", "ruleslogin", "중간"), ("/posts/{id}", "allow create: if request.auth.uid != null;", "", ""),
    ("/posts/{id}", "allow read: if request.auth != null;", "", ""), ("/posts/{id}", "allow write: if request.auth != null && request.auth.uid == resource.data.owner;", "", ""),
    ("/posts/{id}", "allow write: if request.time < timestamp.date(2027, 1, 1);", "rulestime", "높음"), ("/posts/{id}", "allow read, write: if false;", "", ""),
    ("/posts/{id}", "// allow read, write: if true;", "", ""), ("/posts/{id}", "/* allow write; */", "", ""),
])
def test_firestore(path, rule, key, severity):
    assert found(f"{HEAD}    match {path} {{\n      {rule}\n    }}\n  }}\n}}\n") == ([(key, severity)] if key else [])


@pytest.mark.parametrize("rule, bad", [
    ("allow write: if request.auth.uid == userId;", True), ("allow write: if mine(userId);", True), ("allow create: if request.auth.uid == userId;", True), ("allow delete: if request.auth.uid == userId;", False),
    ("allow write: if isAdmin();", False), ("allow update: if request.auth.uid == userId && !('role' in request.resource.data);", False),
    ("allow update: if mine(userId) && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name']);", False),
])
def test_role_kept_in_a_document_the_member_can_change(rule, bad):
    helpers = "function mine(id) { return request.auth.uid == id; }\nfunction isAdmin() { return get(/databases/$(db)/documents/users/$(request.auth.uid)).data.role == 'admin'; }\n"
    assert found(f"{HEAD}{helpers}match /users/{{userId}} {{\n{rule}\n}}\n}}\n}}\n") == ([("rulesrole", "높음")] if bad else [])


@pytest.mark.parametrize("rule, key", [
    ("allow write: if request.auth.uid == userId;", "rulesfile"), ("allow write: if request.auth.uid == userId && request.resource.size < 1000;", ""), ("allow write;", "rulesopen"), ("allow read;", ""),
])
def test_storage(rule, key):
    assert [k for k, _ in found(f"{STORAGE}match /photos/{{userId}}/{{file}} {{\n{rule}\n}}\n}}\n}}\n", "storage.rules")] == ([key] if key else [])


@pytest.mark.parametrize("inside, keys", [
    ('".read": true,\n".write": true', ["rulesopen", "rulesopen"]), ('".read": "auth != null"', ["ruleslogin"]), ('"notices": { ".read": true, ".write": false }', []), ('"users": { ".read": true }', ["rulesopen"]),
    ('"users": { "$uid": { ".read": "$uid === auth.uid", ".write": "$uid === auth.uid" } }', []), ('".write": "now < 1700000000000"', ["rulestime"]), ('// ".read": true\n".write": false', []),
])
def test_realtime_database(inside, keys):
    text = '{\n  // 규칙\n  "rules": {\n' + inside + "\n  }\n}\n"
    assert [k for k, _ in found(text, "database.rules.json")] == keys == [k for k, _ in found(text, "")]


def test_sample_broken_and_large_files():
    assert tool_for_text(SAMPLES["rules"]) == "code_checker"
    issues = check_code(SAMPLES["rules"]).issues
    assert [(i.line, i.key) for i in sorted(issues, key=lambda i: i.line)] == [(9, "ruleslogin"), (10, "rulesrole"), (17, "rulesopen"), (20, "rulestime")] and all(i.good and i.why for i in issues)
    dice, text = random.Random(7), SAMPLES["rules"] + STORAGE + '{"rules": {".read": true}}'
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "a.rules")
    for piece in ("{", "}", '"', "match /a/{b} {\n", "allow read;\n", "allow read: if ", "allow read, ", "f(", "function f() { return f(f()); }\n", "/*", "match /{", "(", "a() && "):
        for head in (HEAD, '{"rules": {".read": true, '):
            start = time.time()
            check_code(head + piece * (200_000 // len(piece)), "a.rules")
            assert time.time() - start < 6, piece
