package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPublicClientRegistrationAndLoopbackRedirect(t *testing.T) {
	clients, err := parsePublicClients(`[{"client_id":"taskly-dev","redirect_uri":"http://127.0.0.1/callback"},{"client_id":"taskly-mobile","redirect_uris":["com.example.taskly:/callback","https://mobile.example.test/callback"],"login_start_uri":"https://example.test/start?restart=1"}]`, "taskly-web")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{clientID: "taskly-web", redirectURI: "https://api.example.test/auth/oauth/callback", loginStartURI: "https://taskly.example.test/login", publicClients: clients}
	if a.registeredLoginStartURI("taskly-web") != "https://taskly.example.test/login" ||
		a.registeredLoginStartURI("taskly-mobile") != "https://example.test/start?restart=1" ||
		a.registeredLoginStartURI("taskly-dev") != "" || a.registeredLoginStartURI("unknown") != "" {
		t.Fatal("unexpected login start URL registration")
	}
	for _, test := range []struct {
		clientID string
		uri      string
		want     bool
	}{
		{"taskly-web", "https://api.example.test/auth/oauth/callback", true},
		{"taskly-web", "http://127.0.0.1:9000/callback", false},
		{"taskly-dev", "http://127.0.0.1:49152/callback", true},
		{"taskly-dev", "http://127.0.0.1:49152/other", false},
		{"taskly-dev", "http://localhost:49152/callback", false},
		{"taskly-dev", "http://127.0.0.1:0/callback", false},
		{"taskly-mobile", "com.example.taskly:/callback", true},
		{"taskly-mobile", "https://mobile.example.test/callback", true},
		{"taskly-mobile", "https://mobile.example.test/callback/", false},
		{"taskly-mobile", "com.example.taskly:/other", false},
		{"unknown", "com.example.taskly:/callback", false},
	} {
		if got := a.registeredRedirect(test.clientID, test.uri); got != test.want {
			t.Errorf("%s %s: got %t, want %t", test.clientID, test.uri, got, test.want)
		}
	}
}

func TestInvalidPublicRegistration(t *testing.T) {
	for _, raw := range []string{
		`[{"client_id":"x","redirect_uris":[]}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/cb","redirect_uris":["https://other.test/cb"]}]`,
		`[{"client_id":"x","redirect_uris":["https://example.test/cb","https://example.test/cb"]}]`,
		`[{"client_id":"x","redirect_uris":["https://example.test/cb","https://example.test/cb#"]}]`,
		`[{"client_id":"x","redirect_uris":["onepassword://sso/oidc/redirect"]}]`,
		`[{"client_id":"x","oidc":true,"redirect_uris":["onepassword://sso/oidc/redirect/other"]}]`,
		`[{"client_id":"taskly-web","redirect_uri":"https://example.test/callback"}]`,
		`[{"client_id":"x","redirect_uri":"http://example.test/callback"}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/callback#fragment"}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/callback"},{"client_id":"x","redirect_uri":"https://other.test/callback"}]`,
		`[{"client_id":"x","redirect_uri":"taskly:/callback"}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/callback","login_start_uri":"//example.test/start"}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/callback","login_start_uri":"http://example.test/start"}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/callback","login_start_uri":"https://user@example.test/start"}]`,
		`[{"client_id":"x","redirect_uri":"https://example.test/callback","login_start_uri":"https://example.test/start#fragment"}]`,
	} {
		if _, err := parsePublicClients(raw, "taskly-web"); err == nil {
			t.Errorf("accepted unsafe registration: %s", raw)
		}
	}
}

func TestPublicClientTokenAuthentication(t *testing.T) {
	a := &app{clientID: "taskly-web", clientSecret: "web-secret", publicClients: map[string]publicClientRegistration{"taskly-dev": {RedirectURI: "http://127.0.0.1/callback"}}}
	for _, test := range []struct {
		name, auth, form string
		wantStatus       int
		wantClient       string
	}{
		{"public", "", "client_id=taskly-dev", 200, "taskly-dev"},
		{"confidential", "Basic dGFza2x5LXdlYjp3ZWItc2VjcmV0", "", 200, "taskly-web"},
		{"confidential with form credentials", "", "client_id=taskly-web&client_secret=web-secret", 200, "taskly-web"},
		{"confidential with wrong form secret", "", "client_id=taskly-web&client_secret=wrong", 401, ""},
		{"form secret without client ID", "", "client_secret=web-secret", 401, ""},
		{"missing", "", "", 401, ""},
		{"public with secret", "", "client_id=taskly-dev&client_secret=bad", 401, ""},
		{"public with bearer", "Bearer bad", "client_id=taskly-dev", 401, ""},
		{"confidential without secret", "", "client_id=taskly-web", 401, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(test.form))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.auth != "" {
				r.Header.Set("Authorization", test.auth)
			}
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			clientID, ok := a.authenticateTokenClient(w, r, true)
			if ok != (test.wantStatus == 200) || clientID != test.wantClient {
				t.Fatalf("got client=%q ok=%t", clientID, ok)
			}
			if !ok && w.Code != test.wantStatus {
				t.Fatalf("got status=%d, want=%d", w.Code, test.wantStatus)
			}
		})
	}
}

func TestTokenRejectsAmbiguousClientCredentials(t *testing.T) {
	for _, test := range []struct {
		name, query string
		form        url.Values
		basic       bool
	}{
		{"credentials in query", "?client_id=taskly-web&client_secret=web-secret", nil, false},
		{"secret in query", "?client_secret=web-secret", url.Values{"client_id": {"taskly-web"}}, false},
		{"client ID in query", "?client_id=taskly-web", url.Values{"client_secret": {"web-secret"}}, false},
		{"duplicate client ID", "", url.Values{"client_id": {"taskly-web", "other"}, "client_secret": {"web-secret"}}, false},
		{"duplicate secret", "", url.Values{"client_id": {"taskly-web"}, "client_secret": {"web-secret", ""}}, false},
		{"basic and post", "", url.Values{"client_id": {"taskly-web"}, "client_secret": {"web-secret"}}, true},
		{"duplicate redirect URI", "", url.Values{"redirect_uri": {"https://example.test/callback", ""}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := &app{clientID: "taskly-web", clientSecret: "web-secret"}
			r := httptest.NewRequest(http.MethodPost, "/oauth/token"+test.query, strings.NewReader(test.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.basic {
				r.SetBasicAuth(a.clientID, a.clientSecret)
			}
			w := httptest.NewRecorder()
			a.token(w, r)
			if w.Code != http.StatusBadRequest || mcpDecodeJSON(t, w)["error"] != "invalid_request" {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
