"""A confidential OAuth client for testing the Auth flow without a relying service."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from html import escape
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

ORIGIN = os.environ["QA_ORIGIN"]
MAIL_ORIGIN = os.environ["QA_MAIL_ORIGIN"]
CLIENT_ID = "taskly-auth-qa"
CLIENT_SECRET = os.environ["QA_CLIENT_SECRET"]
REDIRECT = ORIGIN + "/qa/callback"
API = "http://auth:3067"
FLOW_COOKIE = "__Host-taskly-qa-oauth"
FLOW_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


def api_json(path, *, authorization, data=None):
    headers = {"Authorization": authorization}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(data).encode()
    with urlopen(Request(API + path, data, headers), timeout=5) as response:
        return json.load(response)


class Client(BaseHTTPRequestHandler):
    def do_GET(self):
        target = urlsplit(self.path)
        if target.path == "/":
            self.page("Taskly Auth QA",
                      '<p>テスト用 OAuth クライアントから認証を開始します。</p>'
                      '<p>テストアカウント <code><!--email_off-->qa-login@nagaoka-ct.ac.jp<!--/email_off--></code></p>'
                      '<p>OAuth 管理用アカウント <code><!--email_off-->qa-oauth-admin@nagaoka-ct.ac.jp<!--/email_off--></code></p>'
                      '<p><a class="primary" href="/qa/start">ログインを開始</a></p>'
                      '<p><a href="/qa/sentry">Sentry の送信をテスト</a></p>'
                      f'<p><a href="{escape(MAIL_ORIGIN)}" target="_blank" rel="noopener">メールキャッチャーを開く</a></p>')
        elif target.path == "/qa/start":
            self.start()
        elif target.path == "/qa/callback":
            self.callback(parse_qs(target.query))
        else:
            self.send_error(404)

    def start(self):
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = urlencode({
            "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT,
            "scope": "taskly:login", "state": state, "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        self.send_response(303)
        self.send_header("Location", ORIGIN + "/oauth/authorize?" + params)
        self.send_header("Cache-Control", "no-store")
        self.flow_cookie(state + "." + verifier, 600)
        self.end_headers()

    def callback(self, query):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
            state, verifier = cookies[FLOW_COOKIE].value.split(".")
        except (CookieError, KeyError, ValueError):
            state, verifier = "", ""
        returned_state = query.get("state", [""])[0]
        code = query.get("code", [""])[0]
        if (query.get("iss") != [ORIGIN] or not FLOW_TOKEN.fullmatch(returned_state)
                or not hmac.compare_digest(state, returned_state)
                or not FLOW_TOKEN.fullmatch(verifier) or not FLOW_TOKEN.fullmatch(code)):
            self.page("ログインを確認できませんでした",
                      '<p><a href="/qa/start">ログインをやり直す</a></p>', 400)
            return
        basic = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        try:
            tokens = api_json("/oauth/token", authorization="Basic " + basic, data={
                "grant_type": "authorization_code", "code": code,
                "redirect_uri": REDIRECT, "code_verifier": verifier,
            })
            profile = api_json("/oauth/userinfo", authorization="Bearer " + tokens["access_token"])
            subject = profile["sub"]
            if not subject:
                raise ValueError("missing subject")
        except (URLError, TimeoutError, KeyError, ValueError):
            self.page("OAuth の引き渡しに失敗しました",
                      '<p><a href="/qa/start">ログインをやり直す</a></p>', 502, clear_flow=True)
            return
        self.page("ログイン完了",
                  "<p>認可コードをトークンに交換し、UserInfo の応答を確認しました。</p>"
                  f"<p>テストユーザー ID <code>{escape(str(subject))}</code></p>"
                  '<p><a class="primary" href="/profile">アカウント設定へ</a></p>'
                  '<p><a href="/">QA ホームへ戻る</a></p>', clear_flow=True)

    def flow_cookie(self, value, max_age):
        self.send_header("Set-Cookie", f"{FLOW_COOKIE}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax")

    def page(self, title, content, status=200, *, clear_flow=False):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        if clear_flow:
            self.flow_cookie("", 0)
        body = f"""<!doctype html>
<html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} | Taskly Auth QA</title>
<style>
  :root {{ color-scheme: light dark; font: 16px/1.65 system-ui; }}
  body {{ margin: 0; }}
  main {{ box-sizing: border-box; max-width: 40rem; margin: 12vh auto 0; padding: 2rem; }}
  h1 {{ font-size: clamp(1.7rem, 5vw, 2.4rem); line-height: 1.25; }}
  code {{ overflow-wrap: anywhere; }}
  a {{ color: light-dark(#5b21b6, #c4b5fd); text-underline-offset: .2em; }}
  a.primary {{ display: inline-block; padding: .65rem 1.25rem; border-radius: .5rem;
    color: white; background: #6d28d9; font-weight: 650; text-decoration: none; }}
</style>
<main><h1>{title}</h1>{content}</main></html>
""".encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        # The callback query contains the authorization code.
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Client).serve_forever()
