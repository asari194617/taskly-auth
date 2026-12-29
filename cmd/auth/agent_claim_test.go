package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAgentRegistrationConfig(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	if cfg, err := parseAgentConfig("0", "", ""); cfg != nil || err != nil {
		t.Fatal("disabled registration must not initialize")
	}
	for _, bad := range []string{"http://taskly.example", "https://taskly.example/path", "https://name@taskly.example", "https://taskly.example?"} {
		if _, err := parseAgentConfig("1", bad, key); err == nil {
			t.Fatalf("accepted invalid resource %q", bad)
		}
	}
}

func TestAgentClaimFlowMySQL(t *testing.T) {
	f := newMCPMySQLFixture(t)
	a := f.a
	a.agent = &agentConfig{resource: "https://taskly.example.test", key: bytes.Repeat([]byte{19}, 32)}
	a.ready = true
	if _, err := a.db.ExecContext(t.Context(), agentRegistrationsTable); err != nil {
		t.Fatal(err)
	}
	user, session := f.user()
	_, otherSession := f.user()
	var email string
	if err := a.db.QueryRowContext(t.Context(), `SELECT email FROM users WHERE id=?`, user).Scan(&email); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.registerAgentRoutes(mux)
	mux.HandleFunc("POST /oauth/token", a.token)
	mux.HandleFunc("POST /oauth/revoke", a.revoke)
	handler := a.wrapAPI(mux)
	request := func(method, path, body, contentType, auth string, formOrigin string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, a.issuer+path, strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		if formOrigin != "" {
			r.Header.Set("Origin", formOrigin)
		}
		if strings.HasPrefix(auth, agentTokenPrefix) {
			r.Header.Set("Authorization", "Bearer "+auth)
		} else if auth != "" {
			r.AddCookie(&http.Cookie{Name: a.sessionCookieName(), Value: auth})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	reg := request("POST", "/agent/identity", `{"type":"service_auth","login_hint":"`+email+`"}`, "application/json", "", "")
	if reg.Code != 200 {
		t.Fatalf("register status %d", reg.Code)
	}
	var registered struct {
		ID    string `json:"registration_id"`
		Token string `json:"claim_token"`
		Claim struct {
			Code string `json:"user_code"`
			URL  string `json:"verification_uri"`
		} `json:"claim"`
	}
	if err := json.Unmarshal(reg.Body.Bytes(), &registered); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.db.Exec(`DELETE FROM auth_agent_registrations WHERE registration_id=?`, registered.ID)
	})
	claimURL, err := url.Parse(registered.Claim.URL)
	if err != nil {
		t.Fatal(err)
	}
	get := request("GET", claimURL.RequestURI(), "", "", session, "")
	if get.Code != 200 || !strings.Contains(get.Body.String(), "user-code") {
		t.Fatalf("claim form status %d", get.Code)
	}
	poll := func() *httptest.ResponseRecorder {
		values := url.Values{"grant_type": {agentGrantClaim}, "claim_token": {registered.Token}}
		return request("POST", "/oauth/token", values.Encode(), "application/x-www-form-urlencoded", "", "")
	}
	if response := poll(); response.Code != 400 || !strings.Contains(response.Body.String(), "authorization_pending") {
		t.Fatalf("unapproved claim returned %d", response.Code)
	}
	if response := poll(); response.Code != 400 || !strings.Contains(response.Body.String(), "slow_down") {
		t.Fatalf("rapid poll returned %d", response.Code)
	}
	values := url.Values{"user_code": {registered.Claim.Code}, "attempt": {claimURL.Query().Get("attempt")}}
	for _, input := range [][2]string{{otherSession, a.issuer}, {session, "https://unrelated.example"}} {
		if forged := request("POST", agentCompletePath, values.Encode(), "application/x-www-form-urlencoded", input[0], input[1]); forged.Code != 403 {
			t.Fatalf("incorrect account or origin accepted: %d", forged.Code)
		}
	}
	if accepted := request("POST", agentCompletePath, values.Encode(), "application/x-www-form-urlencoded", session, a.issuer); accepted.Code != 200 {
		t.Fatalf("confirmation status %d", accepted.Code)
	}
	if _, err := a.db.Exec(`UPDATE auth_agent_registrations SET last_poll_at=NULL WHERE registration_id=?`, registered.ID); err != nil {
		t.Fatal(err)
	}
	issued := poll()
	var token agentTokenResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &token); err != nil || issued.Code != 200 || token.Scope != agentScope || token.Assertion == "" {
		t.Fatalf("token exchange status %d", issued.Code)
	}
	if response := poll(); response.Code != 400 {
		t.Fatalf("claim replay status %d", response.Code)
	}
	if status := request("POST", "/agent/introspect", "", "", token.Token, ""); !strings.Contains(status.Body.String(), `"active":true`) {
		t.Fatalf("issued token was not active: %d", status.Code)
	}
	revoke := url.Values{"token": {token.Token}}
	if response := request("POST", "/oauth/revoke", revoke.Encode(), "application/x-www-form-urlencoded", "", ""); response.Code != 200 {
		t.Fatalf("revoke status %d", response.Code)
	}
	if status := request("POST", "/agent/introspect", "", "", token.Token, ""); !strings.Contains(status.Body.String(), `"active":false`) {
		t.Fatalf("revoked token remained active: %d", status.Code)
	}
	exchange := url.Values{"grant_type": {agentGrantJWT}, "assertion": {token.Assertion}}
	if response := request("POST", "/oauth/token", exchange.Encode(), "application/x-www-form-urlencoded", "", ""); response.Code != 400 {
		t.Fatalf("revoked assertion replay status %d", response.Code)
	}
}
