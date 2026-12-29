package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	oidcTestClient    = "onepassword-sso"
	oidcWebRedirect   = "https://team.1password.com/sso/oidc/redirect/"
	oidcAppRedirect   = "onepassword://sso/oidc/redirect"
	oidcWebOriginTest = "https://team.1password.com"
)

func configureOIDCTest(t *testing.T, a *app) http.Handler {
	t.Helper()
	clients, err := parsePublicClients(`[{"client_id":"onepassword-sso","oidc":true,"redirect_uris":["https://team.1password.com/sso/oidc/redirect/","onepassword://sso/oidc/redirect"]}]`, a.clientID)
	if err != nil {
		t.Fatal(err)
	}
	a.publicClients = clients
	a.ready = true
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.configureOIDC(base64.StdEncoding.EncodeToString(der)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.registerOIDCRoutes(mux)
	mux.HandleFunc("GET /oauth/authorize", a.withRegistry((*app).authorize))
	return a.wrapAPI(mux)
}

func TestOIDCDiscoveryAndBrowserCORS(t *testing.T) {
	a := &app{issuer: "https://issuer.example.test", uiURL: "https://login.example.test"}
	handler := configureOIDCTest(t, a)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, oidcDiscoveryPath, nil))
	var metadata map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &metadata) != nil ||
		metadata["issuer"] != a.issuer || metadata["jwks_uri"] != a.issuer+oidcJWKSPath ||
		metadata["token_endpoint"] != a.issuer+oidcTokenPath {
		t.Fatalf("invalid discovery response: %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		path, origin, allow string
		status              int
	}{
		{oidcDiscoveryPath, oidcWebOriginTest, "*", http.StatusNoContent},
		{oidcJWKSPath, "https://other.example.test", "*", http.StatusNoContent},
		{oidcTokenPath, oidcWebOriginTest, oidcWebOriginTest, http.StatusNoContent},
		{oidcUserinfoPath, oidcWebOriginTest, oidcWebOriginTest, http.StatusNoContent},
		{oidcTokenPath, "https://other.example.test", "", http.StatusForbidden},
		{"/auth/login", oidcWebOriginTest, "", http.StatusForbidden},
		{"/oauth/token", oidcWebOriginTest, "", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodOptions, tc.path, nil)
		req.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.status || w.Header().Get("Access-Control-Allow-Origin") != tc.allow ||
			w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("preflight %s from %s: %d %v", tc.path, tc.origin, w.Code, w.Header())
		}
	}
	if err := a.configureOIDC(""); err == nil {
		t.Fatal("accepted an enabled OIDC client with no signing key")
	}
	a.ready = false
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, oidcDiscoveryPath, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unready OIDC provider published discovery: %d", w.Code)
	}
}
