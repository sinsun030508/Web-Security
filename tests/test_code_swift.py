"""스위프트 코드(iOS 앱, Vapor 서버) 검사."""
import random
import time

import pytest

from lab.any_tool import tool_for_text
from lab.code_check import SAMPLES, check_code

APP = r'''import UIKit
import WebKit

final class LinkController: UIViewController, URLSessionDelegate {
    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        guard let url = URLContexts.first?.url else { return }
        let next = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first?.value ?? ""
        webView.load(URLRequest(url: URL(string: next)!))
        webView.evaluateJavaScript("open('\(next)')")
    }
    func application(_ app: UIApplication, open url: URL, options: [Any]) -> Bool {
        webView.load(URLRequest(url: url))
        return true
    }
    func ok(_ app: UIApplication, open url: URL) {
        guard url.scheme == "https", url.host == "shop.example" else { return }
        webView.load(URLRequest(url: url))
    }
    func save(accessToken: String, title: String) {
        UserDefaults.standard.set(accessToken, forKey: "accessToken")
        print("token \(accessToken)")
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways
        let sql = "SELECT * FROM memo WHERE title = '\(title)'"
        sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        let api = URL(string: "http://api.shopping.com/v1")
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}
let apiSecretKey = "9f8a7b6c5d4e3f2a"
'''
SCREEN = r'''import SwiftUI
struct A: View {
    @AppStorage("authToken") var token = ""
    var body: some View {
        Text("a").onOpenURL { url in
            webView.load(URLRequest(url: url))
        }
        Text("print(\(password))")
        // print(password)
    }
}
'''
SERVER = r'''import Vapor

func routes(_ app: Application) throws {
    app.get("users") { req async throws -> [User] in
        let name: String = try req.query.get(at: "name")
        return try await sql.raw("SELECT * FROM users WHERE name = '\(unsafeRaw: name)'").all(decoding: User.self)
    }
    app.get("ok") { req async throws -> [User] in
        let name = try req.query.get(String.self, at: "name")
        let id = try req.query.get(Int.self, at: "id")
        return try await sql.raw("SELECT * FROM users WHERE name = \(bind: name)").all(decoding: User.self)
    }
    app.get("go") { req -> Response in
        let next = req.query[String.self, at: "next"] ?? "/"
        return req.redirect(to: next)
    }
    app.get("file") { req -> Response in
        let name = req.parameters.get("name")!
        return req.fileio.streamFile(at: app.directory.publicDirectory + name)
    }
    app.get("fetch") { req async throws -> ClientResponse in
        try await req.client.get(URI(string: req.query["url"]!))
    }
    app.get("hi") { req -> Response in
        let name = req.query[String.self, at: "name"] ?? ""
        return Response(status: .ok, headers: ["Content-Type": "text/html"], body: .init(string: "<h1>\(name)</h1>"))
    }
    app.get("orders", ":id") { req async throws -> Order in
        guard let order = try await Order.find(req.parameters.get("id"), on: req.db) else { throw Abort(.notFound) }
        return order
    }
    app.post("users") { req async throws -> User in
        let user = try req.content.decode(User.self)
        try await user.save(on: req.db)
        return user
    }
    app.get("pages") { req -> Response in
        let page = pages[req.query["p"] ?? ""] ?? "/"
        return req.redirect(to: page)
    }
}
'''


def found(text, name=""):
    result = check_code(text, name or "붙여 넣은 코드")
    assert not result.error
    return sorted((i.line, i.key) for i in result.issues)


def test_app():
    assert check_code(APP).lang == "swift" and tool_for_text(APP) == "code_checker"
    assert found(APP) == [(8, "webview"), (9, "webview"), (12, "webview"), (20, "prefs"), (21, "applog"), (22, "keychain"), (24, "sqli"), (25, "cleartext"), (28, "tls"), (31, "secret")]
    assert found(SCREEN) == [(3, "prefs"), (6, "webview")]


def test_server():
    assert found(SERVER) == [(6, "sqli"), (15, "redirect"), (19, "traversal"), (22, "ssrf"), (26, "xss"), (29, "owner"), (34, "mass")]
    assert {i.severity for i in check_code(SERVER).issues if i.key not in ("owner", "mass")} == {"높음"}


def route(body):
    return "import Vapor\n\nfunc routes(_ app: Application) throws {\n    app.get(\"a\") { req async throws -> String in\n        let x = req.query[String.self, at: \"x\"] ?? \"\"\n" + body + "\n    }\n}\n"


@pytest.mark.parametrize("body, key", [
    ('guard let y = req.parameters.get("y") else { throw Abort(.badRequest) }\nreturn req.redirect(to: y)', "redirect"), ('process.arguments = ["-c", "ping \\(x)"]', "cmdi"), ('let file = folder.appendingPathComponent(x)', "traversal"),
    ('return req.redirect(to: "/item/\\(x)")', ""), ('let n = Int(x) ?? 0\ntry await sql.raw("SELECT * FROM a WHERE b = \\(unsafeRaw: String(n))")', ""), ('let name = URL(fileURLWithPath: x).lastPathComponent\nlet file = folder.appendingPathComponent(name)', ""),
    ('guard allowed.contains(x) else { throw Abort(.notFound) }\nreturn req.redirect(to: x)', ""), ('/* req.redirect(to: x) */', ""), ('let s = #"req.redirect(to: \\(x))"#', ""), ('process.arguments = ["-c", "1", x]', ""),
])
def test_flow(body, key):
    assert [k for _, k in found(route(body))] == ([key] if key else [])


@pytest.mark.parametrize("line, key", [
    ('let url = URL(string: "http://localhost:8080")', ""), ('UserDefaults.standard.set(true, forKey: "hasToken")', ""), ('UserDefaults.standard.set(nil, forKey: "authToken")', ""), ('let passwordKey = "user.password"', ""),
    ('let hash = Insecure.MD5.hash(data: Data(password.utf8))', "storage"), ('#if DEBUG\nwebView.isInspectable = true\n#endif', ""), ('webView.isInspectable = true', "appdebug"), ('let old = NSKeyedUnarchiver.unarchiveObject(with: data)', "deserialize"),
    ('let t = SecTrustEvaluateWithError(trust, nil)\nif t { done(.useCredential, URLCredential(trust: trust)) }', ""),
])
def test_shapes(line, key):
    assert [k for _, k in found("import Foundation\nfunc a() {\n" + line + "\n}\n", "A.swift")] == ([key] if key else [])


def test_sample_broken_and_large_files():
    issues = check_code(SAMPLES["swift"]).issues
    assert {i.key for i in issues} == {"webview", "applog", "prefs", "keychain", "sqli", "tls"} and all(i.good and i.why for i in issues)
    dice, text = random.Random(5), SAMPLES["swift"] + SERVER
    for _ in range(150):
        a, b = sorted(dice.randrange(len(text)) for _ in range(2))
        check_code(text[:a] + text[b:], "A.swift")
    for piece in ('"\\\\(', '"""', "func a(", "func a(x: String) { b(x) }\n", 'let a = "\\\\(b)" + c\n', "/*", "{", "a.b(", "if let a = b, ", "guard let x = y else { return }\n", "let a = b\n", "print(", "req.query[", "a = b +\n", "(a, ", '#"'):
        for head in ("import Vapor\nfunc a(x: String) {\n", "import UIKit\nfunc a(_ b: C, open url: URL) {\n"):
            start = time.time()
            check_code(head + piece * (200_000 // len(piece)), "A.swift")
            assert time.time() - start < 6, piece
