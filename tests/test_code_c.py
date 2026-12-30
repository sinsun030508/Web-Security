"""C와 C++ 코드 검사."""

import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code

HEAD = "#include <stdio.h>\n#include <string.h>\n\n"


def found(text, name="a.c"):
    result = check_code(text, name)
    assert not result.error and result.lang == "c"
    return [(i.key, i.severity) for i in sorted(result.issues, key=lambda i: i.line)]


def in_main(body):
    return f"{HEAD}int main(int argc, char **argv) {{\n    char name[32], line[256];\n    {body}\n    return 0;\n}}\n"


@pytest.mark.parametrize("body, issue", [
    ("gets(line);", ("overflow", "높음")), ("fgets(line, sizeof line, stdin);", None), ("strcpy(name, argv[1]);", ("overflow", "높음")), ('strcpy(name, "guest");', None), ("strcpy(name, other);", ("overflow", "낮음")),
    ("if (strlen(argv[1]) >= sizeof name) return 1;\n    strcpy(name, argv[1]);", None), ("fgets(line, sizeof line, stdin);\n    line[3] = 0;\n    strcat(name, line);", ("overflow", "높음")), ("// strcpy(name, argv[1]);", None),
    ('sprintf(name, "%s", argv[1]);', ("overflow", "높음")), ('sprintf(name, "%.10s", argv[1]);', None), ('sprintf(name, "%d", atoi(argv[1]));', None), ('snprintf(name, sizeof name, "%s", argv[1]);', None),
    ('scanf("%s", name);', ("overflow", "높음")), ('scanf("%31s", name);', None), ('scanf("%d", &count);', None), ('sscanf(line, "%"SIZE"s", name);', None),
    ("printf(argv[1]);", ("format", "높음")), ("printf(message);", ("format", "중간")), ('printf("%s", argv[1]);', None), ("printf(USAGE);", None), ('printf(_("hello"));', None), ("syslog(LOG_INFO, argv[1]);", ("format", "높음")),
    ("system(argv[1]);", ("cmdi", "높음")), ('system("ls");', None), ('snprintf(line, sizeof line, "ping %s", argv[1]);\n    system(line);', ("cmdi", "높음")), ('snprintf(line, sizeof line, "ping -c %d", atoi(argv[1]));\n    system(line);', None),
    ('snprintf(line, sizeof line, "ping %s", host);\n    popen(line, "r");', ("cmdi", "중간")), ('std::string host; std::cin >> host;\n    system(("ping " + host).c_str());', ("cmdi", "높음")), ('std::string cmd = "ping " + std::string(argv[1]);\n    system(cmd.c_str());', ("cmdi", "높음")),
    ('snprintf(line, sizeof line, "SELECT * FROM a WHERE b = \'%s\'", argv[1]);\n    sqlite3_exec(db, line, 0, 0, 0);', ("sqli", "높음")), ('sqlite3_exec(db, "SELECT 1", 0, 0, 0);', None),
    ("curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);", ("tls", "높음")), ("curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);", None), ("unsigned token = rand();", ("token", "중간")), ("int dice = rand() % 6;", None), ("MD5(password, n, out);", ("storage", "중간")),
    ('const char *db_password = "pX93kd02ks";', ("secret", "높음")), ('const char *password = "/etc/passwd";', None),
])
def test_statement(body, issue):
    assert found(in_main(body)) == ([issue] if issue else [])


def test_defines_and_functions_are_kept_apart():
    assert found(HEAD + '#define LOG(x) printf(x)\n#define TWO(x) \\\n  printf(x); \\\n  gets(x)\n#define DB_PASSWORD "pX93kd02ks"\n') == [("secret", "높음")]
    assert found(HEAD + 'void a(char *x) {\n    fgets(x, 9, stdin);\n}\nvoid b(char *x) {\n    printf(x);\n}\n') == [("format", "중간")]


def test_sample_broken_and_large_files():
    issues = check_code(SAMPLES["c"]).issues
    assert tool_for_text(SAMPLES["c"]) == "code_checker" and [i.key for i in sorted(issues, key=lambda i: i.line)] == ["secret", "overflow", "format", "cmdi"]
    assert all(i.good and i.why for i in issues) and "7d21e0" not in " ".join(i.source for i in issues) and check_code("x();", "a.cpp").lang == "c"
    dice, text = random.Random(14), SAMPLES["c"]
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "a.c")
    for piece in ('"', "'", "/*", "(", "{", "}\n", "strcpy(", "strcpy(name, line);\n", "strcat(a,", "a = b;\n", "a", " ", "\n", "#", "#a\\\n", "\\\n", "\\", "printf(x", "%s", "cin >> a", "a + ", '"a" ', "scanf(\"%s\"", "token = ", "token", "a, ", "*"):
        for text in (piece * (200_000 // len(piece)), in_main(piece * (200_000 // len(piece)))):
            start = time.time()
            check_code(text, "a.c")
            assert time.time() - start < 6, piece
