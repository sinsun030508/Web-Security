"""사고 조사 연습의 열두 번째 사건: 쿠폰 앱이 쇼핑몰 앱과 같은 주소를 등록해, 로그인 결과를 대신 받아 적립금을 빼 갔다."""

SCHEME, COUPON = "exampleshop", "com.example.couponbox"
THIEF, GIFT = "203.0.113.140", "/api/points/gift"

SHOP = f"""\
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:label="쇼핑몰" android:allowBackup="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <activity android:name=".LoginActivity" android:exported="true" android:launchMode="singleTop">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="{SCHEME}" android:host="login" />
      </intent-filter>
    </activity>
  </application>
</manifest>
"""
OTHER = f"""\
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{COUPON}">
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:label="쿠폰상자">
    <activity android:name=".HomeActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <activity android:name=".ContinueActivity" android:label="쇼핑몰로 계속하기" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="{SCHEME}" android:host="login" />
      </intent-filter>
    </activity>
  </application>
</manifest>
"""
CODE = f"""\
package com.example.shop

import android.content.Intent
import android.net.Uri
import android.util.Log
import androidx.appcompat.app.AppCompatActivity

class LoginActivity : AppCompatActivity() {{
    fun startLogin() {{
        val page = "https://shop.example/oauth/authorize?response_type=code&client_id=shop-app&redirect_uri={SCHEME}://login"
        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(page)))
    }}

    override fun onNewIntent(intent: Intent) {{
        super.onNewIntent(intent)
        val code = intent.data?.getQueryParameter("code") ?: return
        api.exchange(code) {{ accessToken ->
            Log.d("login", "accessToken=$accessToken")
            session.save(accessToken)
        }}
    }}
}}
"""


def _log() -> str:
    phone, thief = "Mozilla/5.0 (Linux; Android 16) Chrome/143.0 Mobile", "python-requests/2.32.5"
    ask = f"GET /oauth/authorize?response_type=code&client_id=shop-app&redirect_uri={SCHEME}%3A%2F%2Flogin"
    rows = [("20:01:12", "198.51.100.21", ask, 302, 0, phone), ("20:01:13", "198.51.100.21", "POST /oauth/token", 200, 612, "ShopApp/5.2 (Android 16)"), ("20:01:15", "198.51.100.21", "GET /api/me", 200, 340, "ShopApp/5.2 (Android 16)"),
            ("20:07:40", "198.51.100.34", ask, 302, 0, phone), ("20:07:44", THIEF, "POST /oauth/token", 200, 612, thief), ("20:07:45", THIEF, "GET /api/me", 200, 338, thief), ("20:07:47", THIEF, f"POST {GIFT}", 200, 51, thief),
            ("20:11:09", "192.0.2.200", "GET /.env", 404, 162, "Mozilla/5.0 zgrab/0.x"), ("20:11:10", "192.0.2.200", "GET /wp-login.php", 404, 162, "Mozilla/5.0 zgrab/0.x"),
            ("20:15:03", "198.51.100.58", ask, 302, 0, phone), ("20:15:06", THIEF, "POST /oauth/token", 200, 612, thief), ("20:15:07", THIEF, "GET /api/me", 200, 341, thief), ("20:15:09", THIEF, f"POST {GIFT}", 200, 51, thief),
            ("20:22:30", "198.51.100.77", ask, 302, 0, phone), ("20:22:31", "198.51.100.77", "POST /oauth/token", 200, 612, "ShopApp/5.2 (Android 15)"), ("20:22:33", "198.51.100.77", "GET /api/orders", 200, 2204, "ShopApp/5.2 (Android 15)"),
            ("20:31:18", "198.51.100.90", ask, 302, 0, phone), ("20:31:22", THIEF, "POST /oauth/token", 200, 612, thief), ("20:31:23", THIEF, "GET /api/me", 200, 339, thief), ("20:31:25", THIEF, f"POST {GIFT}", 200, 51, thief),
            ("20:44:02", "198.51.100.34", "GET /api/points", 200, 128, "ShopApp/5.2 (Android 16)")]
    return "".join(f'{ip} - - [26/Jan/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
LINE = CODE[:CODE.index("Log.d")].count("\n") + 1
CLUES = [
    ("단서 1. 쇼핑몰 앱의 설정", "우리 앱의 `AndroidManifest.xml`입니다. 앱은 브라우저를 열어 로그인시키고, 결과를 이 앱으로 돌려받습니다.", SHOP, "code_checker"),
    ("단서 2. 쿠폰 앱의 설정", "피해를 본 회원의 휴대전화에 모두 깔려 있던 `쿠폰상자`의 설정입니다. 우리 회사와 관계없는 앱입니다.", OTHER, "code_checker"),
    ("단서 3. 쇼핑몰 앱의 로그인 코드", "`startLogin`이 브라우저를 열고, `onNewIntent`가 돌아온 결과를 받아 서버에서 로그인 토큰으로 바꿉니다.", CODE, "code_checker"),
    ("단서 4. 서버의 접속 기록", "1월 26일 저녁의 기록입니다. 시각은 한국 시간입니다. 정상이라면 로그인을 시작한 휴대전화가 `/oauth/token`도 부릅니다.", ACCESS, "log_checker"),
]
QUESTIONS = [
    ("로그인 결과를 앱으로 돌려보내는 주소는 무엇으로 시작하나요? (`://` 앞)", [SCHEME, f"{SCHEME}://", f"{SCHEME}://login"], "단서 1에서 `android:scheme`에 적힌 이름입니다.",
     "`https` 주소와 달리 이런 이름은 주인을 확인하지 않습니다. 어떤 앱이든 똑같이 적을 수 있습니다."),
    ("같은 이름을 등록한 다른 앱의 패키지 이름은?", [COUPON], "단서 2의 맨 윗줄에 있습니다.",
     "같은 이름을 쓰는 앱이 둘이면 휴대전화는 어느 앱으로 열지 묻습니다. 이 앱은 그 목록에 `쇼핑몰로 계속하기`라고 보이게 해 두었습니다."),
    ("로그인을 시작할 때 보냈다면 가로챈 코드를 쓸 수 없게 하는 값은? (주소에 붙이는 이름이나 방식의 이름)", ["code_challenge", "PKCE", "코드 챌린지"], "단서 3의 `page`에 빠져 있습니다. 네 글자 줄임말로 부르는 방식입니다.",
     "앱이 무작위 값을 만들어 그 해시를 먼저 보내고, 코드를 토큰으로 바꿀 때 원래 값을 냅니다. 코드만 훔친 앱은 원래 값을 모릅니다."),
    ("훔친 코드를 토큰으로 바꾼 IP는?", [THIEF], "단서 4에서 로그인 화면을 연 적이 없는데 `/oauth/token`을 부른 곳입니다.", "쿠폰 앱이 받은 코드를 자기 서버로 보냈고, 그 서버가 3~4초 만에 토큰으로 바꿨습니다."),
    ("로그인을 빼앗긴 회원은 몇 명인가요?", ["3", "3명", "세 명", "셋"], "그 IP가 `/oauth/token`을 부른 횟수를 세어 보세요.", "나머지 두 명은 쿠폰 앱이 없거나, 물었을 때 쇼핑몰 앱을 골랐습니다."),
    ("빼앗은 로그인으로 적립금을 보낸 주소는?", [GIFT, f"POST {GIFT}"], "같은 IP가 마지막으로 부른 주소입니다.", "비밀번호를 다시 묻지 않고 적립금을 남에게 보낼 수 있었습니다."),
    ("이번 사고와는 별개로, 앱 코드에서 로그인 토큰이 기록에 남는 줄은 몇 번째인가요?", [str(LINE), f"{LINE}행", f"{LINE}번째", f"{LINE}줄"], "도구로 단서 3을 열면 줄 번호가 나옵니다.", "휴대전화를 컴퓨터에 연결하면 보이고, 오류 보고에 담겨 나가기도 합니다. 조사할 때 함께 고칩니다."),
]
STORY = [("1월 중순", "쿠폰 앱이 새 버전에서 `exampleshop://login`을 등록합니다."), ("1월 26일 20:07:40", "회원이 쇼핑몰 앱에서 로그인을 누르고 브라우저에서 비밀번호를 넣습니다."),
         ("20:07:42쯤", "휴대전화가 어느 앱으로 열지 묻자, 회원은 `쇼핑몰로 계속하기`를 고릅니다. 기록에 없는 일이라 두 앱의 설정으로 짐작한 것입니다."),
         ("20:07:44", f"`{THIEF}`가 받은 코드를 토큰으로 바꿉니다."), ("20:07:47", "그 토큰으로 적립금을 다른 계정에 보냅니다."), ("20:15, 20:31", "회원 두 명이 똑같이 당합니다.")]
TODO = ["서버에서 지난 며칠의 `/oauth/token` 기록을 보고, 로그인을 시작한 곳과 다른 곳에서 바꾼 토큰을 모두 끊습니다. 보낸 적립금도 되돌립니다.", "서버가 `code_challenge` 없는 로그인을 받지 않게 합니다. 앱은 PKCE를 쓰는 버전으로 올립니다.",
        "로그인 결과를 `https://shop.example/login/callback`으로 받고 `autoVerify`를 붙입니다. 우리 사이트에 올린 파일로 주인을 확인하므로 다른 앱이 끼어들지 못합니다.", "적립금 보내기처럼 돌이키기 어려운 일은 비밀번호나 지문을 다시 묻습니다.",
        "앱 코드에서 토큰을 기록에 남기는 줄을 지웁니다.", "쿠폰 앱을 앱 스토어에 신고하고, 회원에게 지우라고 알립니다."]
