"""데스크톱 앱(Electron)의 창과 통로, 셸을 직접 부르는 코드."""

import re

import pytest

from lab import code_electron
from lab.code_check import check_code
from lab.regex_check import LOOKS, judge

USE = "const { app, BrowserWindow, ipcMain, shell, ipcRenderer, contextBridge } = require('electron');\n"


def keys(code, lang="js"):
    return {i.key: i.severity for i in check_code(code, lang=lang).issues}


@pytest.mark.parametrize("code, expected", [
    ("new BrowserWindow({ webPreferences: { nodeIntegration: true } });", {"electronwin": "높음"}), ("new BrowserWindow({ webPreferences: { contextIsolation: false } });", {"electronwin": "높음"}), ("new BrowserWindow({ webPreferences: { sandbox: false } });", {"electronwin": "낮음"}), ("new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true } });", {}), ("// nodeIntegration: true", {}),
    ("function go(url) { shell.openExternal(url); }", {"electronopen": "중간"}), ("shell.openExternal('https://shop.example/help');", {}), ("shell.openExternal(`https://shop.example/${id}`);", {}), ("function go(url) { if (new URL(url).protocol === 'https:') shell.openExternal(url); }", {}), ("shell.openExternal(HELP_URL);", {}),
    ("contextBridge.exposeInMainWorld('api', { ipcRenderer });", {"electronipc": "높음"}), ("contextBridge.exposeInMainWorld('api', ipcRenderer);", {"electronipc": "높음"}), ("contextBridge.exposeInMainWorld('api', { send: (channel, data) => ipcRenderer.send(channel, data) });", {"electronipc": "높음"}), ("contextBridge.exposeInMainWorld('api', { invoke: ipcRenderer.invoke });", {"electronipc": "높음"}),
    ("contextBridge.exposeInMainWorld('api', { save: (text) => ipcRenderer.invoke('memo:save', text) });", {}), ("contextBridge.exposeInMainWorld('api', { send: (channel, data) => { if (OK.includes(channel)) ipcRenderer.send(channel, data); } });", {}),
    ("ipcMain.handle('read', (event, file) => fs.readFileSync(file, 'utf8'));", {"electroncall": "중간"}), ("ipcMain.on('run', (event, cmd) => {\n  exec(cmd);\n});", {"electroncall": "높음"}), ("ipcMain.handle('read', (event, file) => {\n  if (!FILES.includes(file)) return null;\n  return fs.readFileSync(file);\n});", {}), ("ipcMain.handle('read', (event, file) => fs.readFileSync(LOG));", {}),
])
def test_electron(code, expected):
    assert keys(USE + code + "\n") == expected


def test_only_for_electron():
    assert "electronwin" not in keys("const options = { sandbox: false, nodeIntegration: true };\n")


@pytest.mark.parametrize("line, bad", [
    ('["sh", "-c", f"ls {x}"]', True), ('["/bin/bash", "-lc", "ls " + x]', True), ('["powershell.exe", "-NoProfile", "-Command", "Get-Item", x]', True), ('["cmd", "/c", "dir " + x]', True), ('["bash", "-c", \'ls "$1"\', "_", x]', False), ('["ls", "-c", x]', False), ('["sh", "job.sh", x]', False), ('["sh", "-c", "ls " + shlex.quote(x)]', False),
])
def test_shell_in_python(line, bad):
    assert (keys(f"import shlex, subprocess\nfrom flask import request\ndef a():\n    x = request.args['x']\n    subprocess.run({line})\n", "python") == {"cmdi": "높음"}) is bad


@pytest.mark.parametrize("line, bad", [
    ('spawn("sh", ["-c", "ls " + req.query.x])', True), ('execFile("powershell.exe", ["-NoProfile", "-Command", `Get-Item ${req.query.x}`], done)', True), ('spawnSync("cmd", ["/c", "dir", req.query.x])', True), ('spawn("bash", ["-c", \'ls "$1"\', "_", req.query.x])', False), ('spawn("ls", ["-l", req.query.x])', False),
])
def test_shell_in_javascript(line, bad):
    assert ("cmdi" in keys(f'const {{ spawn }} = require("child_process");\napp.get("/a", (req, res) => {{ {line}; }});\n')) is bad


@pytest.mark.parametrize("name, flag, bad", [("powershell.exe", "-Command", True), ("cmd.exe", "/c", True), ("powershell.exe", "-File", False), ("git", "-c", False)])
def test_shell_in_csharp(name, flag, bad):
    code = f'using System.Diagnostics;\napp.MapPost("/a", async (HttpRequest request) =>\n{{\n    var form = await request.ReadFormAsync();\n    var x = form["x"].ToString();\n    var start = new ProcessStartInfo("{name}");\n    start.ArgumentList.Add("{flag}");\n    start.ArgumentList.Add($"dir {{x}}");\n    Process.Start(start);\n}});\n'
    assert (keys(code, "cs") == {"cmdi": "높음"}) is bad


def test_rules_do_not_explode():
    rules = [r for v in vars(code_electron).values() for r in (v if isinstance(v, list) else [v])]
    for rule in [r[1] if isinstance(r, tuple) else r for r in rules]:
        if isinstance(rule, re.Pattern):
            risk = judge(rule.pattern, search=False)
            assert risk.level != "높음" or LOOKS in risk.notes, rule.pattern
