package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const tasklyTestResource = "https://mcp.example.test/mcp"
const tasklyTestRedirect = "https://chatgpt.com/connector_platform_oauth_redirect"

func TestTasklyMCPPolicy(t *testing.T) {
	a := mcpTestApp()
	var err error
	a.tasklyMCP, err = parseTasklyMCPPolicy(tasklyTestRedirect, tasklyTestResource, true)
	if err != nil || a.tasklyMCP == nil {
		t.Fatal("could not configure Taskly MCP")
	}
	for _, values := range [][2]string{{"", tasklyTestResource}, {tasklyTestRedirect, ""}, {tasklyTestRedirect, "https://mcp.example.test/rest"}, {tasklyTestRedirect, "http://mcp.example.test/mcp"}} {
		if _, err := parseTasklyMCPPolicy(values[0], values[1], true); err == nil {
			t.Errorf("invalid policy accepted: %v", values)
		}
	}
	for _, test := range []struct{ client, resource, scope string }{
		{tasklyMCPClientID, mcpTestResource, tasklyMCPScope},
		{tasklyMCPClientID, tasklyTestResource, "taskly:login"},
		{tasklyMCPClientID, tasklyTestResource, "guidance:read"},
		{mcpPublicClientID, tasklyTestResource, tasklyMCPScope},
	} {
		q := url.Values{"client_id": {test.client}, "redirect_uri": {tasklyTestRedirect}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {strings.Repeat("a", 43)}, "state": {strings.Repeat("s", 32)}, "scope": {test.scope}, "resource": {test.resource}}
		w := httptest.NewRecorder()
		a.authorize(w, httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil))
		if w.Code != 400 {
			t.Errorf("cross-resource authorization: %d", w.Code)
		}
	}
	if !a.registeredRedirect(tasklyMCPClientID, tasklyTestRedirect) || a.registeredRedirect(tasklyMCPClientID, tasklyTestRedirect+"/other") {
		t.Fatal("redirect allowlist mismatch")
	}
	w := httptest.NewRecorder()
	a.metadata(w, httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil))
	if !strings.Contains(w.Body.String(), tasklyMCPScope) {
		t.Fatal("metadata omitted Taskly scope")
	}
	a.mcp = nil
	if a.resourcePolicy(tasklyMCPClientID) == nil {
		t.Fatal("Taskly must work independently of Guidance")
	}
}

func TestTasklyMCPOAuthLifecycleMySQL(t *testing.T) {
	f := newMCPMySQLFixture(t)
	var err error
	f.a.tasklyMCP, err = parseTasklyMCPPolicy(tasklyTestRedirect, tasklyTestResource, true)
	if err != nil {
		t.Fatal(err)
	}
	uid, session := f.user()
	requestID, verifier, state := f.authorizeClient(session, tasklyMCPScope, tasklyMCPClientID, tasklyTestRedirect, tasklyTestResource)
	details := mcpDecodeJSON(t, f.consent(session, requestID))
	if details["client_name"] != "ChatGPT · Taskly" || details["resource"] != tasklyTestResource {
		t.Fatalf("wrong consent details: %v", details)
	}
	approval := f.approve(session, requestID, details["csrf_token"].(string), true)
	if approval.Code != 200 {
		t.Fatalf("approval status %d", approval.Code)
	}
	redirect, err := url.Parse(mcpDecodeJSON(t, approval)["redirect_uri"].(string))
	if err != nil || redirect.Query().Get("state") != state || redirect.Query().Get("iss") != f.a.issuer {
		t.Fatal("invalid callback")
	}
	code := redirect.Query().Get("code")
	form := url.Values{"client_id": {tasklyMCPClientID}, "grant_type": {"authorization_code"}, "redirect_uri": {tasklyTestRedirect}, "code": {code}, "code_verifier": {verifier}, "resource": {tasklyTestResource}}
	response := f.token(form, false)
	if response.Code != 200 {
		t.Fatalf("code exchange status %d: %s", response.Code, response.Body)
	}
	set := mcpDecodeJSON(t, response)
	access, refresh := set["access_token"].(string), set["refresh_token"].(string)
	info := f.inspect(access, false)
	if info["active"] != true || info["aud"] != tasklyTestResource || info["client_id"] != tasklyMCPClientID || info["sub"] != strconv.FormatUint(uid, 10) || info["scope"] != tasklyMCPScope {
		t.Fatalf("unexpected introspection: %v", info)
	}
	if f.inspect(access, true)["active"] != false {
		t.Fatal("Guidance backend can introspect Taskly token")
	}
	if f.exchange(access, "guidance:tasks:write").Code == 200 {
		t.Fatal("Taskly token can be exchanged for Guidance")
	}
	userinfo := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	f.a.userinfo(userinfo, req)
	if userinfo.Code != http.StatusUnauthorized {
		t.Fatal("MCP token granted Web userinfo")
	}
	refreshForm := url.Values{"client_id": {tasklyMCPClientID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {mcpTestResource}}
	if f.token(refreshForm, false).Code == 200 {
		t.Fatal("refresh changed resource")
	}
	refreshForm.Set("resource", tasklyTestResource)
	rotated := f.token(refreshForm, false)
	if rotated.Code != 200 {
		t.Fatalf("refresh status %d", rotated.Code)
	}
	next := mcpDecodeJSON(t, rotated)["access_token"].(string)
	if _, err := f.a.db.Exec(`INSERT INTO blocks (user_id) VALUES (?)`, uid); err != nil {
		t.Fatal(err)
	}
	if f.inspect(next, false)["active"] != false {
		t.Fatal("blocked MCP user remained active")
	}
}
