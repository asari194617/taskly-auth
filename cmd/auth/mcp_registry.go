package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// A resource client defines the complete authorization policy for one OAuth
// client. Scope descriptions are operator-managed, never supplied by a caller.
type resourceClient struct {
	ClientID              string                      `json:"client_id"`
	Name                  string                      `json:"name"`
	Resource              string                      `json:"resource"`
	RedirectURIs          []string                    `json:"redirect_uris"`
	Scopes                map[string]scopeDescription `json:"scopes"`
	RequiredScopes        []string                    `json:"required_scopes"`
	IntrospectionClientID string                      `json:"introspection_client_id"`
	SecretSHA256          string                      `json:"secret_sha256,omitempty"`
}

type scopeDescription struct {
	Japanese string `json:"ja"`
	English  string `json:"en"`
}

type resourceBackend struct {
	ClientID     string             `json:"client_id"`
	SecretSHA256 string             `json:"secret_sha256,omitempty"`
	Exchanges    []resourceExchange `json:"exchanges,omitempty"`
}

type resourceExchange struct {
	ParentClientID              string              `json:"parent_client_id"`
	TargetResource              string              `json:"target_resource"`
	TargetIntrospectionClientID string              `json:"target_introspection_client_id"`
	Scopes                      map[string][]string `json:"scopes"`
}

type resourceRegistry struct {
	Clients  map[string]resourceClient  `json:"clients"`
	Backends map[string]resourceBackend `json:"backends"`
}

var resourceClientPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
var resourceScopePattern = regexp.MustCompile(`^[A-Za-z0-9._~:/-]{1,128}$`)

func secretDigest(secret string) string {
	hash := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(hash[:])
}

func validSecretDigest(raw string) bool {
	b, err := hex.DecodeString(raw)
	return err == nil && len(b) == sha256.Size && raw == strings.ToLower(raw)
}

func (c resourceClient) redirectAllowed(uri string) bool {
	for _, registered := range c.RedirectURIs {
		if uri == registered {
			return true
		}
	}
	return false
}

func (c resourceClient) scopes(raw string) (string, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", false
	}
	seen := make(map[string]bool, len(fields))
	for _, scope := range fields {
		if _, ok := c.Scopes[scope]; !ok || seen[scope] {
			return "", false
		}
		seen[scope] = true
	}
	for _, required := range c.RequiredScopes {
		if !seen[required] {
			return "", false
		}
	}
	sort.Strings(fields)
	canonical := strings.Join(fields, " ")
	return canonical, len(canonical) <= 255
}

func (c resourceClient) descriptions(raw string) map[string]scopeDescription {
	labels := make(map[string]scopeDescription)
	for _, scope := range strings.Fields(raw) {
		labels[scope] = c.Scopes[scope]
	}
	return labels
}

func (e resourceExchange) permits(parent resourceClient, scope, parentScopes string) bool {
	required, ok := e.Scopes[scope]
	if !ok || e.ParentClientID != parent.ClientID {
		return false
	}
	canonical, valid := parent.scopes(parentScopes)
	if !valid || canonical != parentScopes {
		return false
	}
	for _, needed := range required {
		if !hasMCPScope(parentScopes, needed) {
			return false
		}
	}
	return true
}

func (b resourceBackend) exchangeFor(parentClient, target string) *resourceExchange {
	for _, exchange := range b.Exchanges {
		if exchange.ParentClientID == parentClient && exchange.TargetResource == target {
			return &exchange
		}
	}
	return nil
}

func (r resourceRegistry) hasExchange() bool {
	for _, b := range r.Backends {
		if len(b.Exchanges) != 0 {
			return true
		}
	}
	return false
}

func (r resourceRegistry) scopeNames() []string {
	seen := map[string]bool{}
	for _, client := range r.Clients {
		for name := range client.Scopes {
			seen[name] = true
		}
	}
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func validText(value string, max int) bool {
	return strings.TrimSpace(value) == value && len(value) > 0 && len([]rune(value)) <= max && !strings.ContainsAny(value, "\r\n\x00")
}

func validResourceScope(name string) bool {
	return name != tasklyLoginScope && resourceScopePattern.MatchString(name)
}

func (r resourceRegistry) validate(legacyID string, legacyPublic map[string]publicClientRegistration, production bool) error {
	if len(r.Clients) > 200 || len(r.Backends) > 200 {
		return errors.New("too many resource registrations")
	}
	available := func(id string) bool {
		_, public := legacyPublic[id]
		return resourceClientPattern.MatchString(id) && id != legacyID && !public
	}
	for id, b := range r.Backends {
		if id != b.ClientID || !available(id) || !validSecretDigest(b.SecretSHA256) {
			return fmt.Errorf("invalid resource backend %q", id)
		}
		if _, exists := r.Clients[id]; exists {
			return fmt.Errorf("resource client and backend share ID %q", id)
		}
	}
	introspector := func(id string) bool { _, exists := r.Backends[id]; return id == legacyID || exists }
	for id, c := range r.Clients {
		if id != c.ClientID || !available(id) || !validText(c.Name, 200) || !validMCPURL(c.Resource, production) || !introspector(c.IntrospectionClientID) || (c.SecretSHA256 != "" && !validSecretDigest(c.SecretSHA256)) || len(c.RedirectURIs) == 0 || len(c.RedirectURIs) > 32 || len(c.Scopes) == 0 || len(c.Scopes) > 32 {
			return fmt.Errorf("invalid resource client %q", id)
		}
		redirects := map[string]bool{}
		for _, redirect := range c.RedirectURIs {
			if !validMCPURL(redirect, production) || redirects[redirect] {
				return fmt.Errorf("invalid callback for %q", id)
			}
			redirects[redirect] = true
		}
		for scope, label := range c.Scopes {
			if !validResourceScope(scope) || !validText(label.Japanese, 500) || !validText(label.English, 500) {
				return fmt.Errorf("invalid scope for %q", id)
			}
		}
		if len(strings.Join(c.RequiredScopes, " ")) > 255 {
			return fmt.Errorf("required scopes exceed storage for %q", id)
		}
		required := map[string]bool{}
		for _, scope := range c.RequiredScopes {
			if _, ok := c.Scopes[scope]; !ok || required[scope] {
				return fmt.Errorf("invalid required scope for %q", id)
			}
			required[scope] = true
		}
	}
	for id, b := range r.Backends {
		seen := map[string]bool{}
		for _, exchange := range b.Exchanges {
			parent, exists := r.Clients[exchange.ParentClientID]
			key := exchange.ParentClientID + "\x00" + exchange.TargetResource
			if !exists || parent.IntrospectionClientID != id || seen[key] || exchange.TargetResource == parent.Resource || !validMCPURL(exchange.TargetResource, production) || !introspector(exchange.TargetIntrospectionClientID) || exchange.TargetIntrospectionClientID == id || len(exchange.Scopes) == 0 || len(exchange.Scopes) > 32 {
				return fmt.Errorf("invalid token exchange for %q", id)
			}
			seen[key] = true
			for scope, required := range exchange.Scopes {
				if !validResourceScope(scope) || len(required) == 0 {
					return fmt.Errorf("invalid exchanged scope for %q", id)
				}
				for _, need := range required {
					if _, exists := parent.Scopes[need]; !exists {
						return fmt.Errorf("invalid parent scope for %q", id)
					}
				}
			}
		}
	}
	return nil
}

func decodeRegistry(reader io.Reader) (registryDocument, error) {
	var doc registryDocument
	raw, err := io.ReadAll(io.LimitReader(reader, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return doc, errors.New("invalid OAuth registry document size")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return doc, errors.New("invalid OAuth registry document")
	}
	if decoder.Decode(new(any)) != io.EOF || doc.Clients == nil || doc.Backends == nil {
		return doc, errors.New("invalid OAuth registry document")
	}
	return doc, nil
}

// The legacy confidential web client is an introspection principal only for
// its existing login tokens and resources explicitly assigned to it.
func (a *app) introspectionPrincipal(r *http.Request) string {
	id, secret, ok := r.BasicAuth()
	if !ok || (r.Form.Get("client_id") != "" && r.Form.Get("client_id") != id) || r.Form.Get("client_secret") != "" {
		return ""
	}
	if equal(id, a.clientID) && equal(secret, a.clientSecret) {
		return id
	}
	backend, ok := a.registrySnapshot().Backends[id]
	if ok && equal(secretDigest(secret), backend.SecretSHA256) {
		return id
	}
	return ""
}
