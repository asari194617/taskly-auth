package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

type publicClientRegistration struct {
	ClientID      string   `json:"client_id"`
	RedirectURI   string   `json:"redirect_uri,omitempty"`
	RedirectURIs  []string `json:"redirect_uris,omitempty"`
	OIDC          bool     `json:"oidc,omitempty"`
	LoginStartURI string   `json:"login_start_uri,omitempty"`
}

func parsePublicClients(raw, confidentialID string) (map[string]publicClientRegistration, error) {
	clients := map[string]publicClientRegistration{}
	if strings.TrimSpace(raw) == "" {
		return clients, nil
	}
	var registrations []publicClientRegistration
	if err := json.Unmarshal([]byte(raw), &registrations); err != nil {
		return nil, fmt.Errorf("invalid public client registration")
	}
	for _, registration := range registrations {
		id := registration.ClientID
		if id == "" || len(id) > 128 || id == confidentialID {
			return nil, fmt.Errorf("invalid public client ID")
		}
		if _, exists := clients[id]; exists {
			return nil, fmt.Errorf("duplicate public client ID")
		}
		if (registration.RedirectURI == "" && len(registration.RedirectURIs) == 0) ||
			(registration.RedirectURI != "" && registration.RedirectURIs != nil) {
			return nil, fmt.Errorf("set either redirect_uri or a non-empty redirect_uris list")
		}
		seen := map[string]bool{}
		for _, redirect := range registration.redirects() {
			native1Password := registration.OIDC && redirect == "onepassword://sso/oidc/redirect"
			if len(redirect) > 2048 || seen[redirect] || (!native1Password && !validPublicRedirect(redirect)) {
				return nil, fmt.Errorf("invalid or duplicate public client redirect")
			}
			seen[redirect] = true
		}
		if registration.LoginStartURI != "" && !validLoginStartURI(registration.LoginStartURI) {
			return nil, fmt.Errorf("invalid public client login start URI")
		}
		clients[id] = registration
	}
	return clients, nil
}

func (c publicClientRegistration) redirects() []string {
	if c.RedirectURI != "" {
		return []string{c.RedirectURI}
	}
	return c.RedirectURIs
}

func validLoginStartURI(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && !strings.ContainsAny(raw, " \\#")
}

func (a *app) registeredLoginStartURI(clientID string) string {
	if clientID == a.clientID {
		return a.loginStartURI
	}
	return a.publicClients[clientID].LoginStartURI
}

func validPublicRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || strings.Contains(raw, "#") || u.User != nil || u.Opaque != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Hostname() != ""
	case "http":
		return isLoopbackRedirectHost(u.Hostname())
	default:
		return strings.Contains(u.Scheme, ".") && u.Host == "" && u.Path != ""
	}
}

func isLoopbackRedirectHost(host string) bool {
	return host == "127.0.0.1" || host == "[::1]" || host == "::1"
}

func (a *app) registeredRedirect(clientID, redirect string) bool {
	if policy := a.resourcePolicy(clientID); policy != nil {
		return policy.redirectAllowed(redirect)
	}
	if clientID == a.clientID {
		return redirect == a.redirectURI
	}
	registration, ok := a.publicClients[clientID]
	if !ok {
		return false
	}
	redirects := registration.redirects()
	if slices.Contains(redirects, redirect) {
		return true
	}
	actual, err := url.Parse(redirect)
	if err != nil || actual.Scheme != "http" || actual.User != nil || strings.Contains(redirect, "#") || actual.Opaque != "" {
		return false
	}
	port, err := strconv.Atoi(actual.Port())
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	for _, registered := range redirects {
		base, err := url.Parse(registered)
		if err == nil && base.Scheme == "http" && isLoopbackRedirectHost(base.Hostname()) &&
			base.Hostname() == actual.Hostname() && base.EscapedPath() == actual.EscapedPath() && base.RawQuery == actual.RawQuery {
			return true
		}
	}
	return false
}
