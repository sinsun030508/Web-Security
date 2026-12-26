"""비밀번호를 기록에 남기는 코드 찾기"""

import time

import pytest

from lab.code_check import check_code


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "seclog"]


@pytest.mark.parametrize("lang, code", [
    ("python", 'logging.info(f"login name={name} password={password}")'), ("python", 'log.debug("login %s %s", name, password)'), ("python", 'current_app.logger.warning("bad login: " + request.form["password"])'), ("python", 'self.logger.info(\n    "x",\n    user.password,\n)'),
    ("python", 'logger.info("pay %s", request.form.get("card_number"))'), ("js", "console.log(`login ${name} ${password}`);"), ("js", "logger.info({ user, pw: req.body.password });"), ("js", "console.log('login', name, password);"),
    ("php", 'Log::info("login $name $password");'), ("php", "error_log('login ' . $_POST['password']);"), ("php", '$this->logger->info("login", [$user->password]);'), ("java", 'log.info("login {} {}", name, password);'), ("java", 'System.out.println("pw=" + request.getParameter("password"));'),
    ("kotlin", 'logger.info("login $name $password")'), ("go", 'log.Printf("login %s %s", name, password)'), ("go", 'slog.Info("login", "pw", r.FormValue("password"))'), ("go", 's.log.Infof("token %s", accessToken)'), ("cs", '_logger.LogInformation("login {Name} {Password}", name, model.Password);'),
    ("cs", 'logger.LogInformation($"login {name} {password}");'), ("ruby", 'Rails.logger.info "login #{name} #{password}"'), ("ruby", "logger.info(params[:password])"), ("rust", 'info!("login {} {}", name, password);'), ("rust", 'info!("login {password}");'),
])
def test_found(lang, code):
    assert found({"php": "<?php\n", "go": "package main\n"}.get(lang, "\n") + code, lang) == [2]


@pytest.mark.parametrize("lang, code", [
    ("python", 'logging.info("login user=%r ok=%s", name, ok)'), ("python", 'logging.info("password changed for %s", name)'), ("python", 'log.info("len %d", len(password))'), ("python", 'log.info("has %s", password is not None)'), ("python", 'log.info("x %s", mask(password))'),
    ("python", 'log.info(f"{name} {check_password(name)}")'), ("python", 'log.info("%s", user.password_hash)'), ("python", '# log.info(password)'), ("python", 'x = math.log(password_count)'), ("python", 'log.info(PASSWORD_RESET)'),
    ("js", "console.log('password', name);"), ("js", "console.log(!!password);"), ("js", "logger.info({ user, password: '****' });"), ("js", "console.log(password.length);"), ("js", "logger.info(password ? 'set' : 'empty');"), ("js", "console.log(process.env.PASSWORD_FILE);"),
    ("php", "Log::info('login $password');"), ("php", 'Log::info("x", ["set" => isset($password)]);'), ("java", 'log.info("password {}", name);'), ("java", 'log.info("x {}", password != null);'), ("java", 'log.warn(messages.invalidPassword);'), ("go", 'log.Printf("password %s", name)'),
    ("cs", 'logger.LogInformation("{Password}", "****");'), ("ruby", 'logger.info "password reset #{name}"'), ("rust", 'info!("{}", password.len());'), ("rust", 'info!("{}", hash_password(name));'),
])
def test_left_alone(lang, code):
    assert found({"php": "<?php\n", "go": "package main\n"}.get(lang, "\n") + code, lang) == []


def test_long_code_is_quick():
    began = time.time()
    check_code("\n".join('logger.info("a (" + ' + "b." * 50 + f"c{n} + (" for n in range(3000)), lang="js")
    check_code("console.log(" + "`${a}" * 20000, lang="js")
    assert time.time() - began < 8


def test_card_and_fixed_code():
    issue, = [i for i in check_code('\nlogging.info(f"{password}")', lang="python").issues if i.key == "seclog"]
    assert issue.severity == "중간" and not found("\n" + issue.good, "python")


@pytest.mark.parametrize("lang, code, bad", [
    ("python", "logging.info(f\"q={request.args.get('q')}\")", True), ("python", 'logging.info("q=%s", request.args.get("q"))', True), ("python", 'logging.info("q=%r", request.args.get("q"))', False), ("python", "logging.info(f\"q={request.args.get('q')!r}\")", False), ("python", 'logging.info("page %s", request.path)', False),
    ("js", "console.log(`q=${req.query.q}`);", True), ("js", 'console.log("q=" + req.query.q);', True), ("js", "logger.info({ q: req.query.q });", False), ("js", "console.log(`q=${JSON.stringify(req.query.q)}`);", False), ("js", "console.log('q', req.query);", False),
    ("php", 'error_log("q=" . $_GET["q"]);', True), ("php", 'error_log("q=" . json_encode($_GET["q"]));', False), ("java", 'log.info("q={}", request.getParameter("q"));', True), ("go", 'log.Printf("q=%s", r.FormValue("q"))', True), ("go", 'log.Printf("q=%q", r.FormValue("q"))', False), ("go", 'slog.Info("x", "q", r.FormValue("q"))', False),
    ("cs", 'logger.LogInformation("q={Q}", Request.Query["q"]);', True), ("ruby", 'logger.info("q=#{params[:q]}")', True), ("ruby", 'logger.info("q=#{params[:q].inspect}")', False),
])
def test_fake_lines(lang, code, bad):
    text = {"php": "<?php\n", "go": "package main\n"}.get(lang, "\n") + code
    issues = [i for i in check_code(text, lang=lang).issues if i.key == "logline"]
    assert bool(issues) == bad
    if bad:
        assert issues[0].severity == "낮음" and not [i for i in check_code("\n" + issues[0].good, lang=lang).issues if i.key == "logline"]


@pytest.mark.parametrize("lang", ["js", "php", "java", "go", "cs", "c", "rules", "graphql"])
def test_escaped_quotes_are_quick(lang):
    began = time.perf_counter()
    for piece in ('\\"\\a', "\\'\\a", "\\`\\a"):
        check_code(piece * 10_000, lang=lang)
    assert time.perf_counter() - began < 5
