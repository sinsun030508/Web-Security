"""GraphQL 스키마와 서버 설정 검사."""

import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code


def found(text, name="", lang="graphql"):
    result = check_code(text, name)
    assert not result.error and result.lang == lang
    return [i.key for i in sorted(result.issues, key=lambda i: i.line)]


@pytest.mark.parametrize("field, bad", [("password: String", True), ("passwordHash: String!", True), ("password: Boolean!", False), ("password: String @private", False), ("passwordChangedAt: String", False), ("# password: String\n  name: String", False)])
def test_fields(field, bad):
    assert found(f"type User {{\n  id: ID!\n  {field}\n}}\n") == (["apifield"] if bad else [])
    assert found(f"input User {{\n  id: ID!\n  {field}\n}}\n") == []


def test_changes_without_a_guard():
    rows = ["add(a: Int): Int @auth", "edit(a: Int): Int @auth", "remove(a: Int): Int", "login(a: Int): Int"]
    text = "type Mutation {\n  " + "\n  ".join(rows) + "\n}\n"
    assert found(text) == ["apiscope"] and found(text.replace(" @auth", "")) == [] and found(text.replace("Mutation {", "Mutation @auth {")) == []


@pytest.mark.parametrize("options, keys", [
    ("schema, validationRules: [depthLimit(5)]", []), ("schema", ["gqldepth"]), ("schema, introspection: true, validationRules: [x]", ["gqlintro"]), ("schema, csrfPrevention: false, validationRules: [x]", ["csrf"]),
    ("schema, includeStacktraceInErrorResponses: true, validationRules: [x]", ["errors"]), ("schema, /* introspection: true, */ validationRules: [x]", []), ("schema, introspection: process.env.DEV === '1', validationRules: [x]", []),
])
def test_apollo(options, keys):
    assert found(f'import {{ ApolloServer }} from "@apollo/server";\nconst server = new ApolloServer({{ {options} }});\n', "a.js", "js") == keys


def test_sample_broken_and_large_files():
    assert tool_for_text(SAMPLES["graphql"]) == "code_checker" and found(SAMPLES["graphql"]) == found(SAMPLES["graphql"], "schema.graphql") == ["apifield", "apiscope"]
    dice, text = random.Random(13), SAMPLES["graphql"]
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "a.graphql")
    for piece in ("type A {\n", "  a: B\n", '"""', '"', "#", "  password: String\n", "  a(", "a: ", "\n", " ", "type "):
        start = time.time()
        check_code("type Mutation {\n" + piece * (200_000 // len(piece)), "a.graphql")
        check_code("type Mutation {\n" + piece * (200_000 // len(piece)))
        assert time.time() - start < 8, piece
