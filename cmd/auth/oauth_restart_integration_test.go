package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLoginRestartSurvivesAuthorizationConsumptionOnMySQL(t *testing.T) {
	f := newMCPMySQLFixture(t)
	a := f.a
	const clientID = "guidance"
	const callback = "https://guidance.example.test/callback"
	const destination = "https://guidance.example.test/auth/start?restart=1"
	a.publicClients = map[string]publicClientRegistration{
		clientID: {RedirectURI: callback, LoginStartURI: destination},
	}
	a.secure = true
	_, session := f.user()
	sessionCookie := &http.Cookie{Name: a.sessionCookieName(), Value: session}
	begin := func(cookie *http.Cookie) (string, *http.Cookie) {
		query := url.Values{
			"client_id": {clientID}, "redirect_uri": {callback}, "response_type": {"code"},
			"code_challenge_method": {"S256"}, "code_challenge": {strings.Repeat("x", 43)},
			"state": {"synthetic-guidance-state"}, "scope": {"taskly:login"},
		}
		r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
		r.RemoteAddr = "192.0.2.138:44323"
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.authorize(w, r)
		redirect, err := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusFound || err != nil || redirect.Path != "/login" {
			t.Fatalf("could not initiate authorization: status=%d", w.Code)
		}
		id := redirect.Query().Get("request_id")
		if id == "" {
			t.Fatal("authorization was missing its request ID")
		}
		f.requests = append(f.requests, id)
		for _, c := range w.Result().Cookies() {
			if c.Name == "__Host-taskly_auth_restart" && c.Secure && c.HttpOnly && c.SameSite == http.SameSiteLaxMode {
				return id, c
			}
		}
		t.Fatal("missing protected restart cookie")
		return "", nil
	}

	id, cookie := begin(nil)
	secondID, secondCookie := begin(cookie)
	if id == secondID || cookie.Value != secondCookie.Value {
		t.Fatal("another tab should get its own request ID and keep the browser binding")
	}
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?request_id="+id, nil)
	r.AddCookie(sessionCookie)
	w := httptest.NewRecorder()
	a.authorize(w, r)
	redirect, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || err != nil || redirect.Path != "/callback" || redirect.Query().Get("code") == "" {
		t.Fatalf("authorization code was not issued: status=%d", w.Code)
	}
	var pending int
	if err := a.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM oauth_authorization_requests WHERE id_hash=?", digest(id)).Scan(&pending); err != nil || pending != 0 {
		t.Fatal("normal authorization did not consume its request")
	}

	restart := func() string {
		r := httptest.NewRequest(http.MethodGet, "/oauth/restart?request_id="+id, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.restartLogin(w, r)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("restart status=%d", w.Code)
		}
		return w.Header().Get("Location")
	}
	if got := restart(); got != destination {
		t.Fatalf("consumed request's restart location=%q", got)
	}
	if _, err := a.db.ExecContext(t.Context(), "UPDATE oauth_login_restarts SET expires_at=UTC_TIMESTAMP() WHERE id_hash=?", digest(id)); err != nil {
		t.Fatal(err)
	}
	if got := restart(); got != a.uiURL+"/login?error=authorization_expired" {
		t.Fatalf("expired request's restart location=%q", got)
	}
}
