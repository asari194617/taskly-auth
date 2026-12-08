package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireUISameOriginRead(t *testing.T) {
	const ui = "https://auth-qa.example.test"
	const separateAPI = "https://api.example.test"
	for _, test := range []struct {
		name, method, issuer, origin, fetchSite, uiHeader string
		allowed                                           bool
	}{
		{"same origin GET", http.MethodGet, ui, "", "same-origin", "1", true},
		{"same origin header required", http.MethodGet, ui, "", "same-origin", "", false},
		{"cross-site GET", http.MethodGet, ui, "", "cross-site", "1", false},
		{"fetch metadata required", http.MethodGet, ui, "", "", "1", false},
		{"POST requires Origin", http.MethodPost, ui, "", "same-origin", "1", false},
		{"reject another Origin", http.MethodGet, ui, separateAPI, "same-origin", "1", false},
		{"separate API requires Origin", http.MethodGet, separateAPI, "", "same-origin", "1", false},
		{"separate API accepts UI Origin", http.MethodGet, separateAPI, ui, "same-site", "1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := &app{issuer: test.issuer, uiURL: ui}
			r := httptest.NewRequest(test.method, "/auth/login/restart", nil)
			r.Header.Set("Origin", test.origin)
			r.Header.Set("Sec-Fetch-Site", test.fetchSite)
			r.Header.Set("X-Auth-UI", test.uiHeader)
			if allowed := a.requireUI(httptest.NewRecorder(), r); allowed != test.allowed {
				t.Fatalf("requireUI returned %v, want %v", allowed, test.allowed)
			}
		})
	}
}
