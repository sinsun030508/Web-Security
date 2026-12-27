"""다른 컴퓨터에서 실행할 명령에 섞인 값."""

import pytest

from lab.code_check import check_code
from lab.code_ssh import remote_words

PY = "import paramiko, shlex, subprocess\nimport asyncssh\nfrom flask import request\n\n@app.post('/k')\nasync def k():\n    key = request.form['key']\n    {}\n"
JS = "const {{ NodeSSH }} = require('node-ssh');\nconst {{ Client }} = require('ssh2');\napp.post('/k', (req, res) => {{\n  const key = req.body.key;\n  {}\n}});\n"
GO = 'package main\n\nimport "golang.org/x/crypto/ssh"\n\nfunc save(w http.ResponseWriter, r *http.Request) {{\n\tkey := r.FormValue("key")\n\t{}\n}}\n'
JAVA = "import com.jcraft.jsch.ChannelExec;\nclass A {{\n  void doGet(HttpServletRequest req, HttpServletResponse resp) {{\n    String key = req.getParameter(\"key\");\n    {}\n  }}\n}}\n"
CS = 'using Renci.SshNet;\napp.MapPost("/k", (HttpRequest request) =>\n{{\n    var key = request.Form["key"].ToString();\n    {}\n}});\n'
RUBY = "require 'net/ssh'\ndef save\n  ssh = Net::SSH.start('h', 'u')\n  key = params[:key]\n  {}\nend\n"
PHP = "<?php\n$key = $_POST['key'];\n{}\n"


def keys(lang, shape, line):
    return {i.key for i in check_code(shape.format(line), lang=lang).issues if i.key in ("sshcmd", "cmdi")}


@pytest.mark.parametrize("lang, shape, line", [
    ("python", PY, "subprocess.run(['ssh', 'root@h', f'set {key}'])"), ("python", PY, "subprocess.run(['ssh', '-i', KEYFILE, '-p', '22', 'root@h', 'set', key])"), ("python", PY, "client.exec_command('set ' + key)"), ("python", PY, "await conn.run(f'set {key}')"),
    ("js", JS, "execFile('ssh', ['root@h', `set ${key}`], done);"), ("js", JS, "conn.exec('set ' + key, done);"), ("js", JS, "ssh.execCommand(`set ${key}`);"),
    ("go", GO, 'exec.Command("ssh", "root@h", "set", key).Run()'), ("go", GO, 'exec.CommandContext(r.Context(), "/usr/bin/ssh", "-T", "root@h", "set "+key).Run()'), ("go", GO, 'session.CombinedOutput("set " + key)'),
    ("java", JAVA, 'new ProcessBuilder("ssh", "root@h", "set " + key).start();'), ("java", JAVA, 'new ProcessBuilder(List.of("ssh", "root@h", "set", key)).start();'), ("java", JAVA, 'channel.setCommand("set " + key);'),
    ("cs", CS, 'client.RunCommand($"set {key}");'), ("cs", CS, 'var s = new ProcessStartInfo("ssh"); s.ArgumentList.Add("root@h"); s.ArgumentList.Add($"set {key}");'),
    ("ruby", RUBY, 'ssh.exec!("set #{key}")'), ("ruby", RUBY, 'system("ssh", "root@h", "set #{key}")'), ("php", PHP, 'ssh2_exec($c, "set $key");'), ("php", PHP, '$this->ssh->exec("set $key");'),
])
def test_found(lang, shape, line):
    assert keys(lang, shape, line) == {"sshcmd"}


@pytest.mark.parametrize("lang, shape, line", [
    ("python", PY, "subprocess.run(['ssh', 'root@h', 'set ' + shlex.quote(key)])"), ("python", PY, "subprocess.run(['ssh', 'root@h', 'set'], input=key, text=True)"), ("python", PY, "subprocess.run(['ssh', 'root@h', f'set {LIMIT}'])"), ("python", PY, "client.exec_command('uptime')"), ("python", PY, "subprocess.run(['scp', key, 'root@h:/tmp/a'])"),
    ("js", JS, "execFile('ssh', ['root@h', 'uptime'], done);"), ("js", JS, "/a/.exec(key);"), ("go", GO, 'exec.Command("ssh", "root@h", "uptime").Run()'), ("go", GO, 'session.Run("uptime")'), ("java", JAVA, 'new ProcessBuilder("ssh", "root@h", "uptime").start();'),
    ("cs", CS, 'client.RunCommand("uptime");'), ("ruby", RUBY, 'ssh.exec!("set #{Shellwords.escape(key)}")'), ("php", PHP, 'ssh2_exec($c, "set " . escapeshellarg($key));'),
])
def test_not_found(lang, shape, line):
    assert keys(lang, shape, line) == set()


def test_remote_words():
    assert remote_words(['"-i"', "file", '"-p22"', '"-T"', '"h"', '"a"', "b"]) == ['"a"', "b"] and remote_words(['"h"']) == [] and remote_words([]) == []
