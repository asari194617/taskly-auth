package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const calendarClientID = "calendar-test-client"
const calendarResource = "https://calendar.example.test/mcp"
const calendarRedirect = "https://calendar-client.example.test/callback"
const calendarScope = "calendar:events:read"
const calendarBackendID = "calendar-test-api"
const calendarBackendSecret = "synthetic-calendar-backend-secret-for-tests"

func calendarRegistration() resourceClient {
	return resourceClient{ClientID: calendarClientID, Name: "Calendar test", Resource: calendarResource, RedirectURIs: []string{calendarRedirect}, Scopes: map[string]scopeDescription{calendarScope: {"予定を閲覧する", "Read events"}}, RequiredScopes: []string{calendarScope}, IntrospectionClientID: calendarBackendID}
}

func calendarBackend() resourceBackend {
	return resourceBackend{ClientID: calendarBackendID, SecretSHA256: secretDigest(calendarBackendSecret)}
}

func registryWithCalendar(a *app) resourceRegistry {
	r := a.legacyRegistry()
	r.Clients[calendarClientID] = calendarRegistration()
	r.Backends[calendarBackendID] = calendarBackend()
	return r
}

func TestOAuthRegistryValidation(t *testing.T) {
	a := mcpTestApp()
	for _, test := range []struct {
		name   string
		mutate func(*resourceRegistry)
		valid  bool
	}{
		{"valid third service", func(*resourceRegistry) {}, true},
		{"missing callback", func(r *resourceRegistry) {
			c := r.Clients[calendarClientID]
			c.RedirectURIs = nil
			r.Clients[calendarClientID] = c
		}, false},
		{"HTTP production resource", func(r *resourceRegistry) {
			c := r.Clients[calendarClientID]
			c.Resource = "http://127.0.0.1/mcp"
			r.Clients[calendarClientID] = c
		}, false},
		{"legacy scope", func(r *resourceRegistry) {
			c := r.Clients[calendarClientID]
			c.Scopes["taskly:login"] = scopeDescription{"ログイン", "Login"}
			r.Clients[calendarClientID] = c
		}, false},
		{"missing scope labels", func(r *resourceRegistry) {
			c := r.Clients[calendarClientID]
			c.Scopes[calendarScope] = scopeDescription{}
			r.Clients[calendarClientID] = c
		}, false},
		{"unknown required scope", func(r *resourceRegistry) {
			c := r.Clients[calendarClientID]
			c.RequiredScopes = []string{"other:scope"}
			r.Clients[calendarClientID] = c
		}, false},
		{"missing introspector", func(r *resourceRegistry) { delete(r.Backends, calendarBackendID) }, false},
		{"conflicting backend ID", func(r *resourceRegistry) { b := calendarBackend(); b.ClientID = a.clientID; r.Backends[a.clientID] = b }, false},
		{"invalid backend digest", func(r *resourceRegistry) {
			b := r.Backends[calendarBackendID]
			b.SecretSHA256 = "plaintext"
			r.Backends[calendarBackendID] = b
		}, false},
		{"exchange cross-source", func(r *resourceRegistry) {
			b := r.Backends[calendarBackendID]
			b.Exchanges = []resourceExchange{{ParentClientID: mcpPublicClientID, TargetResource: "https://target.example.test/mcp", TargetIntrospectionClientID: a.clientID, Scopes: map[string][]string{"target:read": {"guidance:read"}}}}
			r.Backends[calendarBackendID] = b
		}, false},
		{"unknown exchange parent scope", func(r *resourceRegistry) {
			b := r.Backends[calendarBackendID]
			b.Exchanges = []resourceExchange{{ParentClientID: calendarClientID, TargetResource: "https://target.example.test/mcp", TargetIntrospectionClientID: a.clientID, Scopes: map[string][]string{"target:read": {"calendar:write"}}}}
			r.Backends[calendarBackendID] = b
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry := registryWithCalendar(a)
			test.mutate(&registry)
			if got := registry.validate(a.clientID, a.publicClients, true) == nil; got != test.valid {
				t.Fatalf("valid=%v want %v", got, test.valid)
			}
		})
	}
	valid := registryDocument{Revision: 2, resourceRegistry: registryWithCalendar(a)}
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRegistry(bytes.NewReader(data))
	if err != nil || decoded.Revision != 2 || len(decoded.Clients) != 2 {
		t.Fatalf("document round trip: %v", err)
	}
	for _, invalid := range []string{`{}`, `{"revision":0,"clients":{},"backends":{},"unknown":true}`, `{"revision":0,"clients":{},"backends":{}}{}`} {
		if _, err := decodeRegistry(strings.NewReader(invalid)); err == nil {
			t.Fatal("invalid registry accepted")
		}
	}
}

func TestOAuthRegistryThirdServiceMySQL(t *testing.T) {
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
	var exported bytes.Buffer
	if err := a.registryCommand(t.Context(), []string{"export"}, nil, &exported); err != nil {
		t.Fatal(err)
	}
	doc, err := decodeRegistry(&exported)
	if err != nil || doc.Revision != 0 || len(doc.Clients) != 1 {
		t.Fatalf("legacy export: %v", err)
	}
	doc.Clients[calendarClientID] = calendarRegistration()
	doc.Backends[calendarBackendID] = calendarBackend()
	input, _ := json.Marshal(doc)
	var result bytes.Buffer
	if err := a.registryCommand(t.Context(), []string{"apply"}, bytes.NewReader(input), &result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.String(), "revision 1") {
		t.Fatalf("apply output: %s", result.String())
	}
	if err := a.registryCommand(t.Context(), []string{"apply"}, bytes.NewReader(input), &result); err == nil {
		t.Fatal("stale registry write accepted")
	}
	_, session := f.user()
	wrapped := func(handler func(*app, http.ResponseWriter, *http.Request), r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.withRegistry(handler)(w, r)
		return w
	}
	verifier, _ := randomToken()
	hash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(hash[:])
	q := url.Values{"client_id": {calendarClientID}, "redirect_uri": {calendarRedirect}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {challenge}, "state": {strings.Repeat("s", 32)}, "scope": {calendarScope}, "resource": {calendarResource}}
	request := httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil)
	request.AddCookie(&http.Cookie{Name: "taskly_auth_session", Value: session})
	authorized := wrapped((*app).authorize, request)
	if authorized.Code != 302 {
		t.Fatalf("authorize %d: %s", authorized.Code, authorized.Body)
	}
	consentURL, _ := url.Parse(authorized.Header().Get("Location"))
	requestID := consentURL.Query().Get("request_id")
	f.requests = append(f.requests, requestID)
	consentRequest := httptest.NewRequest("GET", "/oauth/consent?request_id="+requestID, nil)
	consentRequest.AddCookie(&http.Cookie{Name: "taskly_auth_session", Value: session})
	consentRequest.Header.Set("Origin", a.uiURL)
	consentRequest.Header.Set("X-Auth-UI", "1")
	consent := wrapped((*app).consent, consentRequest)
	details := mcpDecodeJSON(t, consent)
	if consent.Code != 200 || details["client_name"] != "Calendar test" || details["scope_labels"].(map[string]any)[calendarScope].(map[string]any)["en"] != "Read events" {
		t.Fatalf("consent: %v", details)
	}
	approvalData, _ := json.Marshal(map[string]any{"request_id": requestID, "csrf_token": details["csrf_token"], "approve": true})
	approvalReq := httptest.NewRequest("POST", "/oauth/consent", bytes.NewReader(approvalData))
	approvalReq.Header.Set("Origin", a.uiURL)
	approvalReq.Header.Set("X-Auth-UI", "1")
	approvalReq.AddCookie(&http.Cookie{Name: "taskly_auth_session", Value: session})
	approval := wrapped((*app).approveConsent, approvalReq)
	if approval.Code != 200 {
		t.Fatalf("approve %d", approval.Code)
	}
	callback, _ := url.Parse(mcpDecodeJSON(t, approval)["redirect_uri"].(string))
	code := callback.Query().Get("code")
	form := url.Values{"client_id": {calendarClientID}, "resource": {calendarResource}, "grant_type": {"authorization_code"}, "redirect_uri": {calendarRedirect}, "code": {code}, "code_verifier": {verifier}}
	exchanged := wrapped((*app).token, mcpFormRequest(form, false))
	if exchanged.Code != 200 {
		t.Fatalf("exchange %d: %s", exchanged.Code, exchanged.Body)
	}
	set := mcpDecodeJSON(t, exchanged)
	token := set["access_token"].(string)
	inspect := func(id, secret string) bool {
		req := mcpFormRequest(url.Values{"token": {token}}, false)
		req.SetBasicAuth(id, secret)
		res := wrapped((*app).introspect, req)
		return res.Code == 200 && mcpDecodeJSON(t, res)["active"] == true
	}
	if !inspect(calendarBackendID, calendarBackendSecret) || inspect(a.clientID, a.clientSecret) || inspect(mcpTestBackendClient, mcpTestBackendSecret) {
		t.Fatal("resource introspection crossed principal boundaries")
	}
	var current bytes.Buffer
	if err := a.registryCommand(t.Context(), []string{"export"}, nil, &current); err != nil {
		t.Fatal(err)
	}
	updated, err := decodeRegistry(&current)
	if err != nil {
		t.Fatal(err)
	}
	delete(updated.Clients, calendarClientID)
	delete(updated.Backends, calendarBackendID)
	if _, err := a.replaceRegistry(t.Context(), updated); err != nil {
		t.Fatal(err)
	}
	if inspect(calendarBackendID, calendarBackendSecret) || inspect(a.clientID, a.clientSecret) {
		t.Fatal("removed client token remained active")
	}
	latest, err := a.registryDocument(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	latest.Clients[calendarClientID] = calendarRegistration()
	latest.Backends[calendarBackendID] = calendarBackend()
	if _, err := a.replaceRegistry(t.Context(), latest); err != nil {
		t.Fatal(err)
	}
	if inspect(calendarBackendID, calendarBackendSecret) {
		t.Fatal("re-registering revived revoked access token")
	}
}
