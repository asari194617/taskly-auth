package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestOAuthRegistryAdministrationMySQL(t *testing.T) {
	f := newMCPMySQLFixture(t)
	a := f.a
	if err := a.ensureResourceRegistry(t.Context()); err != nil {
		t.Fatal(err)
	}
	reset := func() {
		if _, err := a.db.Exec(`UPDATE oauth_resource_registry SET revision=0,configuration=NULL WHERE id=1`); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(reset)
	id, session := f.user()
	_, otherSession := f.user()
	command := func(action string) {
		t.Helper()
		if err := a.registryCommand(t.Context(), []string{action, strconv.FormatUint(id, 10)}, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	call := func(method, session, origin string, input any) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if input != nil {
			body, _ = json.Marshal(input)
		}
		r := httptest.NewRequest(method, "/auth/oauth-registry", bytes.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Auth-UI", "1")
		r.Header.Set("Content-Type", "application/json")
		if session != "" {
			r.AddCookie(&http.Cookie{Name: a.sessionCookieName(), Value: session})
		}
		w := httptest.NewRecorder()
		if method == http.MethodGet {
			a.oauthRegistryView(w, r)
		} else {
			a.oauthRegistrySave(w, r)
		}
		return w
	}
	expect := func(w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if w.Code != status || !strings.Contains(w.Body.String(), code) {
			t.Fatalf("status %d, wanted %d (%s): %s", w.Code, status, code, w.Body.String())
		}
	}
	expectProfileRole := func(session string, admin bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/auth/profile", nil)
		r.Header.Set("Origin", a.uiURL)
		r.Header.Set("X-Auth-UI", "1")
		r.AddCookie(&http.Cookie{Name: a.sessionCookieName(), Value: session})
		w := httptest.NewRecorder()
		a.profile(w, r)
		expect(w, http.StatusOK, `"oauth_registry_admin":`+strconv.FormatBool(admin))
	}
	expect(call("GET", "", a.uiURL, nil), 401, "login_required")
	expect(call("GET", session, a.uiURL, nil), 403, "admin_required")
	expectProfileRole(session, false)
	command("grant-admin")
	expectProfileRole(session, true)
	expectProfileRole(otherSession, false)
	expect(call("GET", session, "https://evil.example.test", nil), 403, "invalid_origin")
	expect(call("GET", otherSession, a.uiURL, nil), 403, "admin_required")
	doc := registryDocument{resourceRegistry: registryWithCalendar(a)}
	doc.Clients[calendarClientID] = calendarRegistration()
	if _, err := a.replaceRegistry(t.Context(), doc); err != nil {
		t.Fatal(err)
	}
	view := call("GET", session, a.uiURL, nil)
	expect(view, 200, "calendar-test-client")
	expect(view, 200, `"scope_catalog"`)
	expect(view, 200, tasklyMCPScope)
	if strings.Contains(view.Body.String(), "secret_sha256") || strings.Contains(view.Body.String(), secretDigest(calendarBackendSecret)) {
		t.Fatal("secret hash leaked")
	}
	var loaded registryView
	if err := json.Unmarshal(view.Body.Bytes(), &loaded); err != nil {
		t.Fatal(err)
	}
	edit := registryEdit{registryDocument: loaded.registryDocument}
	client := edit.Clients[calendarClientID]
	client.Name = "Updated calendar"
	edit.Clients[calendarClientID] = client
	expect(call("POST", otherSession, a.uiURL, edit), 403, "admin_required")
	expect(call("POST", session, a.uiURL, edit), 403, "step_up_required")
	if _, err := a.db.Exec(`UPDATE auth_sessions SET security_verified_at=UTC_TIMESTAMP() WHERE token_hash=?`, digest(session)); err != nil {
		t.Fatal(err)
	}
	client.Scopes["calendar:typo"] = scopeDescription{"誤入力", "Typo"}
	expect(call("POST", session, a.uiURL, edit), 400, "select a defined scope")
	delete(client.Scopes, "calendar:typo")
	expect(call("POST", session, a.uiURL, edit), 200, "Updated calendar")
	current, err := a.registryDocument(t.Context(), nil)
	if err != nil || current.Revision != 2 || current.Backends[calendarBackendID].SecretSHA256 != secretDigest(calendarBackendSecret) {
		t.Fatal("registry change or preserved secret missing")
	}
	expect(call("POST", session, a.uiURL, edit), 409, "revision_conflict")
	edit.Revision = 2
	edit.ClientSecrets = map[string]string{calendarClientID: "short"}
	expect(call("POST", session, a.uiURL, edit), 400, "invalid_registry")
	edit.ClientSecrets[calendarClientID] = strings.Repeat("x", 40)
	edit.BackendSecrets = map[string]string{calendarBackendID: strings.Repeat("y", 40)}
	rotated := call("POST", session, a.uiURL, edit)
	expect(rotated, 200, "confidential_clients")
	if strings.Contains(rotated.Body.String(), "secret_sha256") || strings.Contains(rotated.Body.String(), strings.Repeat("x", 40)) {
		t.Fatal("secret leaked after rotation")
	}
	current, err = a.registryDocument(t.Context(), nil)
	if err != nil || current.Clients[calendarClientID].SecretSHA256 != secretDigest(strings.Repeat("x", 40)) || current.Backends[calendarBackendID].SecretSHA256 != secretDigest(strings.Repeat("y", 40)) {
		t.Fatal("secret rotation failed")
	}
	edit.Revision = 3
	edit.ClientSecrets[calendarClientID] = ""
	edit.BackendSecrets = nil
	expect(call("POST", session, a.uiURL, edit), 200, `"confidential_clients":[]`)
	command("revoke-admin")
	expectProfileRole(session, false)
	expect(call("POST", session, a.uiURL, edit), 403, "admin_required")
	expect(call("GET", session, a.uiURL, nil), 403, "admin_required")
}
