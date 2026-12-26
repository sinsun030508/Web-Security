"""서버 코드 검사의 스프링 부분: 컨트롤러, MyBatis, 설정 파일, Thymeleaf 화면."""

import time

import pytest

from lab.code_check import SAMPLES, check_code, guess_lang


def handler(body, inputs="@RequestParam String word", kind="Object", mark='@GetMapping("/a")', klass="@Controller\npublic class ShopController"):
    code = f"package com.shop;\n{klass} {{\n    {mark}\n    public {kind} show({inputs}) {{\n        {body}\n    }}\n}}\n"
    return {(i.key, i.severity) for i in check_code(code, "ShopController.java").issues}


@pytest.mark.parametrize("body, key", [
    ("return jdbc.queryForList(\"SELECT * FROM t WHERE a = '\" + word + \"'\");", "sqli"),
    ("String sql = \"SELECT * FROM t WHERE a = '%s'\".formatted(word);\n        return jdbcTemplate.query(sql, mapper);", "sqli"),
    ("StringBuilder sb = new StringBuilder(\"SELECT * FROM t\");\n        sb.append(\" ORDER BY \" + word);\n        return jdbc.queryForList(sb.toString() + \" WHERE 1=1\");", "sqli"),
    ("return entityManager.createNativeQuery(\"\"\"\n            SELECT * FROM t\n            WHERE a = '\"\"\" + word + \"'\").getResultList();", "sqli"),
    ("return items.findAll(JpaSort.unsafe(word));", "sqli"),
    ("return \"redirect:\" + word;", "redirect"),
    ("return \"redirect:/\" + word;", "redirect"),
    ("return new ModelAndView(\"redirect:\" + word);", "redirect"),
    ("return ResponseEntity.status(302).location(URI.create(word)).build();", "redirect"),
    ("return restTemplate.getForObject(word, String.class);", "ssrf"),
    ("return webClient.get().uri(word).retrieve();", "ssrf"),
    ("return restTemplate.getForObject(\"https://\" + word + \"/a\", String.class);", "ssrf"),
    ("return new FileSystemResource(\"/srv/files/\" + word);", "traversal"),
    ("return Files.readString(root.resolve(word));", "traversal"),
    ("return new SpelExpressionParser().parseExpression(word).getValue();", "code"),
    ("return templateEngine.process(word, context);", "ssti"),
    ("return Runtime.getRuntime().exec(\"ping \" + word.trim());", "cmdi"),
    ("return new ProcessBuilder(\"sh\", \"-c\", \"ping \" + word).start();", "cmdi"),
])
def test_request_value_reaches_sink(body, key):
    assert (key, "높음") in handler(body)


@pytest.mark.parametrize("body", [
    "return jdbc.queryForList(\"SELECT * FROM t WHERE a = ?\", word);",
    "return jdbc.queryForList(\"SELECT * FROM t WHERE a LIKE ?\", \"%\" + word + \"%\");",
    "return entityManager.createQuery(\"SELECT u FROM User u WHERE u.name = :name\").setParameter(\"name\", word);",
    "return items.findByName(word);",
    "if (!ALLOWED.contains(word)) throw new IllegalArgumentException();\n        return jdbc.queryForList(\"SELECT * FROM t ORDER BY \" + word);",
    "String by = switch (word) { case \"a\" -> \"a\"; default -> \"b\"; };\n        return jdbc.queryForList(\"SELECT * FROM t ORDER BY \" + by);",
    "return \"redirect:/orders/\" + word;",
    "return \"redirect:/\";",
    "return restTemplate.getForObject(\"https://api.example/items/{id}\", String.class, word);",
    "return webClient.get().uri(\"/items/{id}\", word).retrieve();",
    "Path file = root.resolve(word).normalize();\n        if (!file.startsWith(root)) throw new IllegalArgumentException();\n        return Files.readString(file);",
    "return new SpelExpressionParser().parseExpression(\"a + b\").getValue(context);",
    "return new ProcessBuilder(\"ping\", \"-c\", \"1\", word).start();",
    "Item item = items.search(word);\n        return jdbc.queryForList(\"SELECT * FROM t WHERE a = \" + item.getId());",
])
def test_quiet_when_safe(body):
    assert not handler(body)


def test_types_that_spring_converts():
    body = "return jdbc.queryForList(\"SELECT * FROM t WHERE a = \" + word);"
    for kind in ("Long", "int", "UUID", "LocalDate", "OrderStatus"):
        assert ("sqli", "높음") not in handler(body, f"@PathVariable {kind} word"), kind
    assert ("sqli", "높음") in handler(body.replace("word", "form.getWord()"), "@RequestBody SearchForm form")
    assert ("sqli", "높음") in handler(body.replace("word", "form.word()"), "SearchForm form")
    assert ("sqli", "높음") not in handler(body.replace("word", "form.getId()"), "@RequestBody SearchForm form")
    # 컨트롤러가 아닌 함수의 값은 어디서 오는지 모른다
    assert handler(body, "String word", mark="") == {("sqli", "중간")}


def test_value_passed_to_a_function_in_the_same_file():
    helper = "return find(word);\n    }}\n    private Object find(String name) {{\n        String sql = \"SELECT * FROM t WHERE a = '\" + name + \"'\";\n        return jdbc.queryForList(sql);".replace("{{", "{").replace("}}", "}")
    assert handler(helper) == {("sqli", "높음")}
    assert handler(helper.replace("find(word)", "find(\"a\")")) == {("sqli", "중간")}


def test_html_answers():
    body = "return \"<b>\" + word + \"</b>\";"
    rest = "@RestController\npublic class ShopController"
    assert handler(body, kind="String", klass=rest) == {("xss", "높음")}
    assert handler(body, kind="String", mark='@ResponseBody @GetMapping("/a")') == {("xss", "높음")}
    assert handler("return ResponseEntity.ok(\"<b>\" + word);", kind="ResponseEntity<String>") == {("xss", "높음")}
    assert handler("return \"hi \" + word;", kind="String", klass=rest) == {("xss", "중간")}
    assert not handler("return HtmlUtils.htmlEscape(word);", kind="String", klass=rest)
    assert not handler(body, kind="String", klass=rest, mark='@GetMapping(value = "/a", produces = MediaType.TEXT_PLAIN_VALUE)')
    assert not handler("return new Item(word);", kind="Item", klass=rest)
    # 화면의 이름에 값을 섞음
    assert handler("return \"hello/\" + word;", kind="String") == {("ssti", "중간")} and not handler("return \"hello\";", kind="String")


def test_upload_and_mass():
    photo = "@RequestParam MultipartFile photo"
    assert handler("photo.transferTo(new File(\"/srv/\" + photo.getOriginalFilename()));", photo) == {("upload", "높음")}
    assert handler("String name = photo.getOriginalFilename();\n        Files.copy(photo.getInputStream(), Path.of(\"/srv\", name));", photo) == {("upload", "높음")}
    assert not handler("String name = UUID.randomUUID() + \".png\";\n        photo.transferTo(new File(\"/srv/\" + name));", photo)
    assert handler("memberRepository.save(member);", "@RequestBody Member member") == {("mass", "중간")}
    assert not handler("memberRepository.save(form.toMember());", "@RequestBody MemberForm form")


@pytest.mark.parametrize("body", ["return orderRepository.findById(id).orElseThrow();", "orderRepository.deleteById(id);", "Order order = orders.findById(id).get();\n        return order;"])
def test_owner_not_checked(body):
    def ask(body, given, mark='@PostMapping("/a")', **more):
        return handler(body, given, mark=mark, **more)

    given = "@PathVariable Long id"
    assert ask(body, given) == {("owner", "중간")}
    assert not ask(body, given + ", Principal principal") and not ask(body, given + ", @AuthenticationPrincipal Member me")
    assert not ask(body, given, mark='@PreAuthorize("hasRole(\'ADMIN\')") @PostMapping("/a")') and not ask(body, given, klass="@Controller\npublic class AdminOrderController")
    assert not ask(body.replace("order", "product").replace("Order", "Product"), given)
    assert not ask("Member me = currentUser.get();\n        " + body, given)


def test_other_shapes():
    def found(code):
        return {(i.key, i.severity) for i in check_code("package a;\nclass A {\n void a() {\n" + code + "\n }\n}", "A.java").issues}
    assert found("config.addAllowedOriginPattern(\"*\");\nconfig.setAllowCredentials(true);") == {("cors", "중간")}
    assert found("config.setAllowCredentials(true);\nconfig.addAllowedOriginPattern(\"*\");") == {("cors", "중간")}
    assert not found("config.addAllowedOriginPattern(\"*\");")
    assert found("http.authorizeHttpRequests(a -> a.requestMatchers(\"/actuator/**\").permitAll());") == {("actuator", "중간")}
    assert found("return NoOpPasswordEncoder.getInstance();") == {("storage", "중간")}
    assert found("cookie.setHttpOnly(false);") == {("cookie", "중간")}
    assert found("var key = Keys.hmacShaKeyFor(\"my-shop-key-2024\".getBytes());") == {("weakkey", "높음")}
    assert found("e.printStackTrace(response.getWriter());") == {("errors", "중간")} and found("e.printStackTrace(writer);\nSystem.out.println(\"a\" + request.getParameter(\"a\"));") == {("logline", "낮음")}
    assert not found("static final String ENV_API_KEY = \"SHOP_API_KEY\";")


def test_mybatis():
    xml = "<!DOCTYPE mapper>\n<mapper namespace=\"a.B\">\n<select id=\"a\">\nSELECT * FROM ${tableName} WHERE a = #{a}\n<!-- ${old} -->\nORDER BY ${sort}\n</select>\n</mapper>"
    for name in ("UserMapper.xml", ""):
        issues = check_code(xml, *([name] if name else [])).issues
        assert [(i.key, i.severity, i.line) for i in issues] == [("sqli", "중간", 6)] and "#{name}" in issues[0].good
    code = "interface M {\n  @Select(\"SELECT * FROM t WHERE a = '${a}'\")\n  A a(String a);\n  @Select(\"SELECT * FROM t WHERE a = #{a}\")\n  A b(String a);\n}"
    assert [(i.key, i.line) for i in check_code(code, "M.java").issues] == [("sqli", 2)]


def test_settings():
    text = "# 설정\nmanagement.endpoints.web.exposure.include=*\nspring.h2.console.enabled=true\nserver.error.include-stacktrace=always\nspring.datasource.password=shop1234\napp.password=${APP_PASSWORD}\n"
    result = check_code(text, "application.properties")
    assert [(i.key, i.line) for i in sorted(result.issues, key=lambda i: i.line)] == [("actuator", 2), ("h2", 3), ("errors", 4), ("secret", 5)]
    assert "shop1234" not in repr(result)
    yml = "spring:\n  datasource:\n    password: shop1234  # 비밀\n  h2:\n    console:\n      enabled: false\nmanagement:\n  endpoints:\n    web:\n      exposure:\n        include: \"*\"\n"
    result = check_code(yml, "application-prod.yml")
    assert [(i.key, i.line) for i in sorted(result.issues, key=lambda i: i.line)] == [("secret", 3), ("actuator", 11)] and "shop1234" not in repr(result)
    assert guess_lang(text) == guess_lang(yml) == "java"
    assert guess_lang("services:\n  web:\n    image: a\n") == "deploy"


def page(text):
    return [(i.deep, i.severity) for i in check_code(text, "a.html").issues]


@pytest.mark.parametrize("text, expected", [
    ("<p th:utext=\"${param.word}\"></p>", [("xss", "높음")]),
    ("<p th:utext=\"${post.body}\"></p>", [("xss", "중간")]),
    ("<p>[(${post.body})]</p>", [("xss", "중간")]),
    ("<script>const a = '[[${word}]]';</script>", [("xss", "높음")]),
    ("<p th:text=\"${__${param.key}__}\"></p>", [("ssti", "높음")]),
    ("<p th:text=\"#{__${key}__}\"></p>", [("ssti", "낮음")]),
    ("<form method=\"post\" action=\"/a\" th:object=\"${a}\"></form>", [("csrf", "중간")]),
])
def test_thymeleaf_problems(text, expected):
    assert page(text) == expected


@pytest.mark.parametrize("text", [
    "<p th:text=\"${post.body}\">[[${post.title}]]</p>",
    "<p th:utext=\"#{shop.hello}\"></p>",
    "<script th:inline=\"javascript\">const a = /*[[${word}]]*/ '';</script>",
    "<form method=\"post\" th:action=\"@{/a}\"></form>",
    "<input th:field=\"*{items[__${row.index}__].name}\">",
])
def test_thymeleaf_quiet(text):
    assert not page(text)


def test_sample():
    issues = check_code(SAMPLES["java"], lang="java").issues
    assert {i.key for i in issues} == {"sqli", "owner", "xss", "upload", "ssrf"}
    assert all(i.good for i in issues) and not any("안전" in i.source for i in issues)


def test_large_files_are_fast():
    began = time.perf_counter()
    method = "  @GetMapping(\"/a\")\n  public Object a(@RequestParam String word, @PathVariable Long id) {\n    String sql = \"SELECT * FROM t WHERE a = '\" + word + \"'\";\n    return jdbc.query(sql, orders.findById(id));\n  }\n"
    assert len(check_code("@RestController\npublic class A {\n" + method * 1800 + "}", "A.java").issues) >= 1800
    web = "@RestController class A { "
    for text in (web + "String a(" * 40000, web + "@GetMapping " * 30000, web + "a.b(" * 90000, web + "A<A<" * 90000, '"""\n' * 90000, web + "class A " * 45000,
                 web + "@GetMapping String a(String a) { return " + "a + " * 90000 + "; }", web + "@Select(\"${\" " * 25000):
        check_code(text, "A.java")
    for text in ("<mapper namespace=\"a\">" + "<!-- ${" * 50000, "<mapper namespace=\"a\">" + "${ a" * 90000):
        check_code(text, "AMapper.xml")
    for text in ("a.b" * 130000, "a: \n" * 90000, " " * 300000 + "a"):
        check_code(text, "application.properties")
        check_code(text, "application.yml")
    for text in ("th:utext=\"" * 40000, "[(${" * 90000, "__${a" * 70000, "<script>[[${" * 30000):
        check_code(text, "a.html")
    assert time.perf_counter() - began < 40


def test_picked_from_a_fixed_map():
    def keys(body, table='Map.of("cup", "https://cup.example")'):
        return {i.key for i in check_code(f"""@RestController
public class A {{
    private static final Map<String, String> SHOPS = {table};
    @GetMapping("/a") public String a(@RequestParam String shop) {{
        {body}
        return rest.getForObject(url, String.class);
    }}
}}""").issues}
    assert keys("String url = SHOPS.get(shop);") == keys('String url = SHOPS.getOrDefault(shop, "https://cup.example");') == set()
    assert "ssrf" in keys("String url = SHOPS.getOrDefault(shop, shop);") and "ssrf" in keys("String url = shop;")
