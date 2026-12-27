"""API 설명서(OpenAPI, Swagger) 검사."""

import json
import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code


def spec(paths=None, **more):
    schemes = {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}
    return {"openapi": "3.1.0", "info": {"title": "a", "version": "1"}, "paths": paths or {}, "components": schemes, **more}


def found(doc, name=""):
    text = doc if isinstance(doc, str) else json.dumps(doc, indent=2)
    result = check_code(text, name)
    assert not result.error and result.lang == "api"
    return [(i.key, i.severity) for i in sorted(result.issues, key=lambda i: i.line)]


SAFE, OPEN, OK = [{"bearer": []}], {"responses": {"204": {"description": "a"}}}, {"200": {"description": "a"}}


def test_login():
    assert found(spec({"/a": {"delete": OPEN}, "/b": {"get": {"security": SAFE, "responses": OK}}})) == [("apiscope", "중간")]
    assert found(spec({"/a": {"delete": OPEN}}, security=SAFE)) == [] and found(spec({"/a": {"delete": OPEN}})) == [("apinologin", "낮음")]
    assert found(spec({"/login": {"post": OPEN}, "/b": {"get": {"security": SAFE, "responses": OK}}})) == [] and found(spec({"/a": {"get": OPEN}})) == []
    assert found(spec({"/a": {"delete": {"security": [], **OPEN}}, "/b": {"get": {"security": SAFE, "responses": OK}}})) == []
    assert found(spec({f"/a{n}": {"put": OPEN} for n in range(9)} | {"/b": {"get": {"security": SAFE, "responses": OK}}})) == [("apiscope", "낮음")]


@pytest.mark.parametrize("url, bad", [("http://api.shop.example/v1", True), ("https://api.shop.example", False), ("http://localhost:8080", False), ("http://10.0.0.3/v1", False), ("http://api:8080", False), ("/v1", False)])
def test_servers(url, bad):
    assert found(spec(servers=[{"url": url}])) == ([("apihttp", "중간")] if bad else [])


def test_swagger_two():
    old = {"swagger": "2.0", "host": "api.shop.example", "schemes": ["http"], "paths": {"/a": {"get": {"responses": {"200": {"schema": {"$ref": "#/definitions/User"}}}}}},
           "securityDefinitions": {"key": {"type": "apiKey", "in": "query", "name": "k"}, "o": {"type": "oauth2", "flow": "implicit"}}, "definitions": {"User": {"properties": {"password": {"type": "string"}}}}}
    assert found(old, "swagger.json") == [("apihttp", "중간"), ("apiquery", "중간"), ("apiflow", "낮음"), ("apifield", "중간")]
    assert found({**old, "schemes": ["http", "https"], "securityDefinitions": {}, "definitions": {}}) == []


@pytest.mark.parametrize("name, field, bad", [
    ("password", {"type": "string"}, True), ("password", {"type": "string", "writeOnly": True}, False), ("passwordHash", {"type": "string"}, True), ("password", {"type": "boolean"}, False), ("passwordChangedAt", {"type": "string"}, False), ("name", {"type": "string"}, False),
])
def test_fields_of_an_answer(name, field, bad):
    shape = {"User": {"properties": {name: field, "boss": {"$ref": "#/components/schemas/User"}}}}
    answer = {"200": {"content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/User"}}}}}}
    assert found(spec({"/a": {"get": {"responses": answer}}}, components={"schemas": shape})) == ([("apifield", "중간")] if bad else [])
    # 받기만 하는 모양에 있는 것은 괜찮다
    assert found(spec({"/login": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}, "responses": OK}}}, components={"schemas": shape})) == []


@pytest.mark.parametrize("name, where, path, key", [("password", "query", "/login", "apiparam"), ("access_token", "query", "/a", "apiparam"), ("token", "header", "/a", ""), ("pageToken", "query", "/a", ""), ("token", "query", "/verify-email", "")])
def test_parameters(name, where, path, key):
    assert found(spec({path: {"get": {"parameters": [{"name": name, "in": where}], "responses": OK}}})) == ([(key, "중간")] if key else [])


def test_sample_broken_and_large_files():
    assert tool_for_text(SAMPLES["api"]) == "code_checker" and found(SAMPLES["api"], "openapi.yaml") == found(SAMPLES["api"])
    issues = check_code(SAMPLES["api"]).issues
    assert {i.key for i in issues} == {"apihttp", "apiparam", "apiscope", "apiquery", "apifield"} and all(i.good and i.why for i in issues)
    dice, whole = random.Random(11), [SAMPLES["api"], json.dumps(spec({"/a": {"get": OPEN}}))]
    for _ in range(150):
        for text in whole:
            a, b = sorted(dice.randrange(len(text)) for _ in range(2))
            check_code(text[:a] + text[b:], "openapi.json" if text[0] == "{" else "openapi.yaml")
    for piece in ("- ", "a: ", "  /a:\n    post:\n      responses: {}\n", "{", "'", "\n", " ", "/a", "$ref: '#/a/b'\n"):
        start = time.time()
        check_code("openapi: 3.0.0\npaths:\n" + piece * (200_000 // len(piece)))
        check_code('{"openapi": "3.0.0", "paths": {' + piece * (200_000 // len(piece)), "openapi.json")
        assert time.time() - start < 6, piece
