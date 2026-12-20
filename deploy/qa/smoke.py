#!/usr/bin/env python3
"""Verify the QA OAuth client, mail delivery, and recovery over the loopback ingress."""

import http.client
import json
import re
import time
from urllib.parse import parse_qs, urlsplit

EMAIL = "qa-smoke@nagaoka-ct.ac.jp"
AUTH = "https://taskly-auth-qa.iy0306.com"
MAIL = "https://taskly-auth-qa-mail.iy0306.com"
COOKIES = {}


def request(url, expected, body=None):
    target = urlsplit(url if url.startswith("https://") else AUTH + url)
    port = {AUTH: 13667, MAIL: 13668}[f"{target.scheme}://{target.netloc}"]
    headers = {"Host": target.netloc}
    if port == 13667:
        headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in COOKIES.items())
    if target.path.startswith("/auth/"):
        headers.update({"Sec-Fetch-Site": "same-origin", "X-Auth-UI": "1"})
    if target.path == "/auth/login":
        headers.update({"CF-Connecting-IP": "8.8.8.8", "X-Auth-CF-Tunnel-IP": "8.8.8.8"})
    if body is not None:
        headers.update({"Origin": AUTH, "Content-Type": "application/json"})
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        path = target.path + ("?" + target.query if target.query else "")
        connection.request("POST" if body is not None else "GET", path, json.dumps(body) if body is not None else None, headers)
        with connection.getresponse() as response:
            data = response.read()
            if response.status != expected:
                raise RuntimeError(f"{target.path} returned HTTP {response.status}; expected {expected}")
            for name, value in response.getheaders():
                if port == 13667 and name.lower() == "set-cookie":
                    cookie, _, attributes = value.partition(";")
                    key, value = cookie.split("=", 1)
                    assert "secure" in attributes.lower() and "httponly" in attributes.lower()
                    COOKIES[key] = value
            return response.headers, data
    finally:
        connection.close()


def latest_message():
    _, body = request(MAIL + "/api/v1/messages?limit=20", 200)
    for message in json.loads(body)["messages"] or []:
        if any(address["Address"] == EMAIL for address in message["To"]):
            return message["ID"]
    return None


def main():
    _, home = request("/", 200)
    assert b"/qa/start" in home
    assert b"qa-login@nagaoka-ct.ac.jp" in home
    assert b"qa-oauth-admin@nagaoka-ct.ac.jp" in home
    assert b'id="app"' in request("/login", 200)[1]
    assert b'href="/qa/sentry"' in home
    assert b'id="send-sentry-test"' in request("/qa/sentry", 200)[1]
    request("/qa-sentry.html", 404)
    request("/theme-init.js", 200)
    request("/qa/callback?iss=" + AUTH + "&state=invalid", 400)

    authorization = request("/qa/start", 303)[0]["Location"]
    assert urlsplit(authorization).path == "/oauth/authorize"
    login_url = request(authorization, 302)[0]["Location"]
    request_id = parse_qs(urlsplit(login_url).query)["request_id"][0]
    request(login_url, 200)
    _, body = request("/auth/login/step", 200, {"email": EMAIL})
    assert json.loads(body) == {"step": "mail-code", "methods": ["code"]}

    previous = latest_message()
    request("/auth/request-code", 202, {"email": EMAIL})
    deadline = time.monotonic() + 15
    while True:
        message_id = latest_message()
        if message_id and message_id != previous:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("Mailpit did not receive a new login code")
        time.sleep(0.5)
    _, message = request(MAIL + "/api/v1/message/" + message_id, 200)
    code = re.search(r"\b[0-9]{6}\b", json.loads(message)["Text"])[0]
    request("/auth/login", 200, {"email": EMAIL, "code": code})
    _, body = request("/auth/login-history", 200)
    latest = json.loads(body)["history"][0]
    assert latest["method"] == "email_code", "history does not contain the new email-code login"
    assert latest["ip_address"] is None and latest["location"] is None, "loopback smoke accepted a visitor IP"

    continuation = "/oauth/authorize?request_id=" + request_id + "&restart=1"
    callback = request(continuation, 302)[0]["Location"]
    assert urlsplit(callback).path == "/qa/callback"
    assert "ログイン完了".encode() in request(callback, 200)[1]
    request(callback, 400)

    recovery = request(continuation, 303)[0]["Location"]
    assert urlsplit(recovery).path == "/login"
    request(recovery, 200)
    request("/auth/login/restart?request_id=" + request_id, 204)
    restart = request("/oauth/restart?request_id=" + request_id, 303)[0]["Location"]
    assert restart == AUTH + "/qa/start"
    new_authorization = request(restart, 303)[0]["Location"]
    assert new_authorization != authorization
    new_callback = request(new_authorization, 302)[0]["Location"]
    assert "ログイン完了".encode() in request(new_callback, 200)[1]

    request("/profile", 200)
    request("/auth/profile", 200)
    auth_session = COOKIES["__Host-taskly_auth_session"]
    assert auth_session
    request("/logout?from=account", 200)
    request("/auth/logout", 204, {})
    assert COOKIES["__Host-taskly_auth_session"] == ""
    COOKIES["__Host-taskly_auth_session"] = auth_session
    request("/auth/profile", 401)
    request("/auth/logout", 204, {})
    print("QA smoke passed: Mailpit login, PKCE callback and UserInfo, replay rejection, restart, and Auth sign-out")


if __name__ == "__main__":
    main()
