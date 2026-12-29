package main

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestOIDCOnePasswordOnMySQL(t *testing.T) {
	f := newMCPMySQLFixture(t)
	a := f.a
	if err := a.ensureResourceRegistry(t.Context()); err != nil {
		t.Fatal(err)
	}
	handler := configureOIDCTest(t, a)
	userID, session := f.user()
	t.Cleanup(func() {
		if _, err := a.db.Exec("DELETE FROM auth_email_verifications WHERE user_id=?", userID); err != nil {
			t.Error(err)
		}
	})

	call := func(method, path string, form url.Values, cookie, origin, access string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: a.sessionCookieName(), Value: cookie})
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if access != "" {
			req.Header.Set("Authorization", "Bearer "+access)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	location := func(w *httptest.ResponseRecorder) *url.URL {
		t.Helper()
		u, err := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusFound || err != nil || u.String() == "" {
			t.Fatalf("authorization: %d %s", w.Code, w.Body.String())
		}
		return u
	}
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"client_id": {oidcTestClient}, "redirect_uri": {oidcWebRedirect},
		"response_type": {"code"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"scope":          {"email openid profile"}, "state": {"onepassword-state"},
		"nonce": {"onepassword-nonce"},
	}
	authorize := func(cookie string) *url.URL {
		return location(call(http.MethodGet, "/oauth/authorize?"+params.Encode(), nil, cookie, "", ""))
	}
	params.Set("prompt", "none")
	if got := authorize("").Query().Get("error"); got != "login_required" {
		t.Fatalf("prompt=none error = %q", got)
	}
	params.Del("prompt")
	if got := authorize(session).Query().Get("error"); got != "access_denied" {
		t.Fatalf("unverified address error = %q", got)
	}
	if _, err := a.db.ExecContext(t.Context(), `INSERT INTO auth_email_verifications (user_id,email,verified_at)
		SELECT id,email,UTC_TIMESTAMP() FROM users WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}

	params.Set("prompt", "login")
	login := authorize(session)
	requestID := login.Query().Get("request_id")
	if login.Path != "/login" || requestID == "" {
		t.Fatal("prompt=login reused an active session")
	}
	f.requests = append(f.requests, requestID)
	resume := "/oauth/authorize?request_id=" + requestID
	if got := location(call(http.MethodGet, resume, nil, session, "", "")); got.Path != "/login" {
		t.Fatal("the previous session satisfied forced reauthentication")
	}
	freshSession, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(t.Context(), `INSERT INTO auth_sessions (token_hash,user_id,expires_at,created_at) VALUES (?,?,?,?)`,
		digest(freshSession), userID, time.Now().Add(time.Hour).UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if got := location(call(http.MethodGet, resume, nil, freshSession, "", "")); got.Query().Get("code") == "" {
		t.Fatal("a fresh session did not complete forced reauthentication")
	}
	params.Del("prompt")

	w := call(http.MethodGet, oidcJWKSPath, nil, "", "", "")
	var jwks struct{ Keys []map[string]string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &jwks) != nil || len(jwks.Keys) != 1 {
		t.Fatalf("JWKS: %d %s", w.Code, w.Body.String())
	}
	key := jwks.Keys[0]
	n, errN := base64.RawURLEncoding.DecodeString(key["n"])
	e, errE := base64.RawURLEncoding.DecodeString(key["e"])
	if errN != nil || errE != nil || key["d"] != "" {
		t.Fatal("invalid public RSA JWK")
	}
	publicKey := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	for _, tc := range []struct{ redirect, origin string }{
		{oidcWebRedirect, oidcWebOriginTest}, {oidcAppRedirect, ""},
	} {
		params.Set("redirect_uri", tc.redirect)
		login := authorize("")
		id := login.Query().Get("request_id")
		if login.Path != "/login" || id == "" {
			t.Fatalf("expected login UI redirect, got %s", login)
		}
		f.requests = append(f.requests, id)
		callback := location(call(http.MethodGet, "/oauth/authorize?request_id="+id, nil, session, "", ""))
		response := callback.Query()
		callback.RawQuery = ""
		if callback.String() != tc.redirect || response.Get("state") != params.Get("state") ||
			response.Get("iss") != a.issuer || response.Get("code") == "" {
			t.Fatalf("incorrect callback: %s", callback)
		}
		form := url.Values{
			"grant_type": {"authorization_code"}, "client_id": {oidcTestClient},
			"code": {response.Get("code")}, "code_verifier": {verifier},
			"redirect_uri": {tc.redirect},
		}
		other := oidcAppRedirect
		if tc.redirect == oidcAppRedirect {
			other = oidcWebRedirect
		}
		form.Set("redirect_uri", other)
		w := call(http.MethodPost, oidcTokenPath, form, "", "", "")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
			t.Fatalf("accepted the other registered URI: %d %s", w.Code, w.Body.String())
		}
		form.Set("redirect_uri", tc.redirect)
		form.Set("code_verifier", strings.Repeat("x", 43))
		w = call(http.MethodPost, oidcTokenPath, form, "", tc.origin, "")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
			t.Fatalf("accepted wrong PKCE verifier: %d %s", w.Code, w.Body.String())
		}
		form.Set("code_verifier", verifier)
		w = call(http.MethodPost, oidcTokenPath, form, "", tc.origin, "")
		var tokens struct {
			IDToken string `json:"id_token"`
			Access  string `json:"access_token"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &tokens) != nil || tokens.Access == "" {
			t.Fatalf("token exchange: %d %s", w.Code, w.Body.String())
		}
		claims := jwt.MapClaims{}
		_, err := jwt.ParseWithClaims(tokens.IDToken, claims, func(token *jwt.Token) (any, error) {
			if token.Header["kid"] != key["kid"] {
				t.Fatal("unexpected signing key")
			}
			return publicKey, nil
		}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(a.issuer),
			jwt.WithAudience(oidcTestClient), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
		hash := sha256.Sum256([]byte(tokens.Access))
		authTime, _ := claims["auth_time"].(float64)
		if err != nil || claims["sub"] != strconv.FormatUint(userID, 10) ||
			claims["nonce"] != params.Get("nonce") || claims["email_verified"] != true ||
			claims["name"] != "Synthetic MCP Student" || authTime <= 0 || authTime > float64(time.Now().Unix()) ||
			claims["at_hash"] != base64.RawURLEncoding.EncodeToString(hash[:16]) {
			t.Fatalf("invalid ID token claims: %v %v", claims, err)
		}
		w = call(http.MethodGet, oidcUserinfoPath, nil, "", tc.origin, tokens.Access)
		var profile map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &profile) != nil ||
			profile["sub"] != claims["sub"] || profile["name"] != claims["name"] ||
			profile["email"] != claims["email"] || profile["email_verified"] != true {
			t.Fatalf("unexpected UserInfo: %d %s", w.Code, w.Body.String())
		}
		w = call(http.MethodPost, oidcTokenPath, form, "", tc.origin, "")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
			t.Fatalf("replayed authorization code: %d %s", w.Code, w.Body.String())
		}
	}
}
