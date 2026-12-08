package main

import (
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationRestart(t *testing.T) {
	requestID := strings.Repeat("a", 43)
	columns := []string{"client_id", "redirect_uri", "state_value", "code_challenge", "scope_value", "expires_at"}
	for _, tt := range []struct {
		name     string
		query    string
		expiry   time.Time
		raced    bool
		status   int
		location string
	}{
		{"missing browser request", "?restart=1", time.Time{}, false, http.StatusSeeOther, "/login?error=authorization_expired"},
		{"expired browser request", "?restart=1", time.Now().Add(-time.Minute), false, http.StatusSeeOther, "/login?error=authorization_expired"},
		{"consumed after lookup", "?restart=1", time.Now().Add(time.Minute), true, http.StatusSeeOther, "/login?error=authorization_expired"},
		{"missing standard request", "", time.Time{}, false, http.StatusBadRequest, ""},
		{"expired standard request", "", time.Now().Add(-time.Minute), false, http.StatusBadRequest, ""},
		{"live browser request", "?restart=1", time.Now().Add(time.Minute), false, http.StatusFound, "/login?request_id=" + requestID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := mcpTestApp()
			rows := mcpSQLStep{query: "FROM oauth_authorization_requests", columns: columns}
			if !tt.expiry.IsZero() {
				rows.values = [][]driver.Value{{a.clientID, a.redirectURI, "state", "challenge", "taskly:login", tt.expiry}}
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
