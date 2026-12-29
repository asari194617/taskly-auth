package main

import (
	"database/sql"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationRestart(t *testing.T) {
	requestID := strings.Repeat("a", 43)
	columns := []string{"client_id", "redirect_uri", "state_value", "code_challenge", "scope_value", "expires_at", "oidc_request"}
	for _, tt := range []struct {
		name     string
		query    string
		expiry   time.Time
		raced    bool
		status   int
		location string
	}{
		{"missing browser request", "?restart=1", time.Time{}, false, http.StatusSeeOther, "/login?error=authorization_expired&request_id=" + requestID},
		{"expired browser request", "?restart=1", time.Now().Add(-time.Minute), false, http.StatusSeeOther, "/login?error=authorization_expired&request_id=" + requestID},
		{"consumed after lookup", "?restart=1", time.Now().Add(time.Minute), true, http.StatusSeeOther, "/login?error=authorization_expired&request_id=" + requestID},
		{"missing standard request", "", time.Time{}, false, http.StatusBadRequest, ""},
		{"expired standard request", "", time.Now().Add(-time.Minute), false, http.StatusBadRequest, ""},
		{"live browser request", "?restart=1", time.Now().Add(time.Minute), false, http.StatusFound, "/login?request_id=" + requestID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := mcpTestApp()
			rows := mcpSQLStep{query: "FROM oauth_authorization_requests", columns: columns}
			if !tt.expiry.IsZero() {
				rows.values = [][]driver.Value{{a.clientID, a.redirectURI, "state", "challenge", "taskly:login", tt.expiry, nil}}
			}
			r := httptest.NewRequest(http.MethodGet, "/oauth/authorize"+tt.query, nil)
			q := r.URL.Query()
			q.Set("request_id", requestID)
			q.Set("redirect_uri", "https://untrusted.example.test/")
			r.URL.RawQuery = q.Encode()
			steps := []mcpSQLStep{rows}
			if tt.raced {
				r.AddCookie(&http.Cookie{Name: a.sessionCookieName(), Value: "test-session"})
				steps = append(steps,
					mcpSQLStep{query: "FROM auth_sessions", columns: []string{"user_id"}, values: [][]driver.Value{{int64(42)}}},
					mcpSQLStep{query: "DELETE FROM oauth_authorization_requests"},
				)
			}
			a.db = mcpScriptDB(t, steps...)
			w := httptest.NewRecorder()
			a.authorize(w, r)

			wantLocation := tt.location
			if wantLocation != "" {
				wantLocation = a.uiURL + wantLocation
			}
			if w.Code != tt.status || w.Header().Get("Location") != wantLocation {
				t.Fatalf("status=%d location=%q, want %d %q", w.Code, w.Header().Get("Location"), tt.status, wantLocation)
			}
			if tt.status == http.StatusBadRequest && !strings.Contains(w.Body.String(), "invalid_request") {
				t.Fatalf("expected OAuth error, got %q", w.Body.String())
			}
		})
	}
}

func TestLoginRestartChecksBrowserAndCurrentRegistration(t *testing.T) {
	const destination = "https://guidance.example.test/auth/start?restart=1"
	requestID := strings.Repeat("a", 43)
	browser := strings.Repeat("b", 43)
	for _, tt := range []struct {
		name     string
		cookie   string
		clientID string
		current  bool
	}{
		{"recognized browser and registration", browser, "guidance", true},
		{"missing cookie", "", "", false},
		{"wrong or expired browser binding", strings.Repeat("c", 43), "", false},
		{"registration removed", browser, "unknown", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := mcpTestApp()
			a.secure = true
			a.publicClients = map[string]publicClientRegistration{"guidance": {LoginStartURI: destination}}
			step := mcpSQLStep{
				query: "AND browser_hash=? AND expires_at>UTC_TIMESTAMP()", err: sql.ErrNoRows,
				check: func(args []driver.NamedValue) {
					if args[0].Value != digest(requestID) || args[1].Value != digest(tt.cookie) {
						t.Fatal("lookup did not bind both the request and browser hashes")
					}
				},
			}
			if tt.clientID != "" {
				step.columns = []string{"client_id"}
				step.values = [][]driver.Value{{tt.clientID}}
				step.err = nil
			}
			if tt.cookie != "" {
				a.db = mcpScriptDB(t, step, step)
			}
			check := func(path string, handler http.HandlerFunc) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodGet, path+"?request_id="+requestID+"&redirect_uri=https://untrusted.example.test", nil)
				r.Header.Set("Origin", a.uiURL)
				r.Header.Set("X-Auth-UI", "1")
				if tt.cookie != "" {
					r.AddCookie(&http.Cookie{Name: a.loginRestartCookieName(), Value: tt.cookie})
				}
				w := httptest.NewRecorder()
				handler(w, r)
				return w
			}
			wantStatus, wantLocation := http.StatusNotFound, a.uiURL+"/login?error=authorization_expired"
			if tt.current {
				wantStatus, wantLocation = http.StatusNoContent, destination
			}
			if w := check("/auth/login/restart", a.loginRestartStatus); w.Code != wantStatus {
				t.Fatalf("availability status=%d, want %d", w.Code, wantStatus)
			}
			w := check("/oauth/restart", a.restartLogin)
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != wantLocation {
				t.Fatalf("restart status=%d location=%q, want %q", w.Code, w.Header().Get("Location"), wantLocation)
			}
		})
	}
}
