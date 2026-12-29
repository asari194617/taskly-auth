package main

import (
	"net/http"
	"strings"
)

func (a *app) discovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Link", `</.well-known/oauth-authorization-server>; rel="service-desc"`)
	w.Header().Add("Vary", "Accept")
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Accept")), "text/markdown") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte("# Taskly Auth API\n\nOAuth authorization server for registered Taskly clients.\n\n[OAuth metadata](/.well-known/oauth-authorization-server)\n"))
		return
	}
	jsonResponse(w, http.StatusOK, map[string]string{
		"service":                       "Taskly Auth API",
		"authorization_server_metadata": "/.well-known/oauth-authorization-server",
	})
}
