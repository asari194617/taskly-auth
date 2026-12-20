package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	tasklyMCPClientID  = "taskly-mcp-chatgpt"
	tasklyMCPScope     = "taskly:mcp"
	mcpPublicClientID  = "nnct-guidance-chatgpt"
	mcpBackendClientID = "nnct-guidance-mcp-backend"
	mcpExchangeGrant   = "urn:ietf:params:oauth:grant-type:token-exchange"
	mcpAccessTokenType = "urn:ietf:params:oauth:token-type:access_token"
)

type mcpOAuthConfig struct{ redirectURI, resource, tasklyResource, backendSecret string }

func parseMCPOAuthConfig(enabled, redirect, resource, tasklyResource, secret string, production bool) (*mcpOAuthConfig, error) {
	if enabled == "0" {
		if redirect != "" || resource != "" || tasklyResource != "" || secret != "" {
			return nil, fmt.Errorf("disabled MCP configuration must be empty")
		}
		return nil, nil
	}
	if enabled != "1" || len(secret) < 32 || resource == tasklyResource || !validMCPURL(redirect, production) || !validMCPURL(resource, production) || !validMCPURL(tasklyResource, production) {
		return nil, fmt.Errorf("invalid MCP OAuth policy")
	}
	r, _ := url.Parse(redirect)
	if r.RawQuery != "" {
		return nil, fmt.Errorf("MCP callback cannot contain a query")
	}
	return &mcpOAuthConfig{redirect, resource, tasklyResource, secret}, nil
}

func validMCPURL(raw string, production bool) bool {
	u, err := url.Parse(raw)
	if err != nil || raw == "" || len(raw) > 2048 || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Hostname() == "" {
		return false
	}
	return u.Scheme == "https" || (!production && u.Scheme == "http" && isLoopbackRedirectHost(u.Hostname()))
}

func mcpScopes(raw string) (string, bool) {
	return guidanceResourceClient("", "", "").scopes(raw)
}

func hasMCPScope(scopes, wanted string) bool {
	for _, s := range strings.Fields(scopes) {
		if s == wanted {
			return true
		}
	}
	return false
}

func singleResource(form url.Values, expected string) bool {
	resources := form["resource"]
	return len(resources) == 1 && resources[0] == expected
}

func (a *app) authenticateMCPBackend(r *http.Request) bool {
	id := a.introspectionPrincipal(r)
	_, exists := a.registrySnapshot().Backends[id]
	return exists
}

func mcpConsentRedirect(registered, state, issuer, code, failure string) string {
	u, _ := url.Parse(registered)
	q := u.Query()
	q.Set("state", state)
	q.Set("iss", issuer)
	if failure != "" {
		q.Set("error", failure)
	} else {
		q.Set("code", code)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Legacy environment variables remain a one-time compatibility source until
// an operator saves the first registry document.
func guidanceResourceClient(redirect, resource, principal string) resourceClient {
	return resourceClient{ClientID: mcpPublicClientID, Name: "ChatGPT · Taskly企業ガイダンス", Resource: resource, RedirectURIs: []string{redirect}, IntrospectionClientID: principal, RequiredScopes: []string{"guidance:read"}, Scopes: map[string]scopeDescription{
		"guidance:read":            {"企業情報・配布資料・会場マップ・自分のガイダンスタスクを確認する", "View company information, handouts, venue maps, and your guidance tasks"},
		"guidance:bookmarks:write": {"「気になる」企業を追加・削除する", "Add or remove companies from your favorites"},
		"guidance:tasks:write":     {"自分のガイダンスタスクの完了状態を変更する", "Change completion of your guidance tasks"},
	}}
}

func parseTasklyMCPPolicy(redirect, resource string, production bool) (*resourceClient, error) {
	if redirect == "" && resource == "" {
		return nil, nil
	}
	if !validMCPURL(redirect, production) || !validMCPURL(resource, production) {
		return nil, fmt.Errorf("invalid Taskly MCP policy")
	}
	u, _ := url.Parse(resource)
	if u.Path != "/mcp" || u.RawPath != "" {
		return nil, fmt.Errorf("invalid Taskly MCP resource")
	}
	return &resourceClient{ClientID: tasklyMCPClientID, Name: "ChatGPT · Taskly", Resource: resource, RedirectURIs: []string{redirect}, RequiredScopes: []string{tasklyMCPScope}, Scopes: map[string]scopeDescription{tasklyMCPScope: {"自分の課題の参照・作成・更新・削除と、自分のプロフィールの参照・表示名・通知言語の変更", "View, create, update and delete your tasks, view your profile, and change your display name and notification language"}}}, nil
}

func (a *app) legacyRegistry() resourceRegistry {
	registry := resourceRegistry{Clients: map[string]resourceClient{}, Backends: map[string]resourceBackend{}}
	if a.mcp != nil {
		registry.Clients[mcpPublicClientID] = guidanceResourceClient(a.mcp.redirectURI, a.mcp.resource, mcpBackendClientID)
		registry.Backends[mcpBackendClientID] = resourceBackend{ClientID: mcpBackendClientID, SecretSHA256: secretDigest(a.mcp.backendSecret), Exchanges: []resourceExchange{{ParentClientID: mcpPublicClientID, TargetResource: a.mcp.tasklyResource, TargetIntrospectionClientID: a.clientID, Scopes: map[string][]string{"guidance:tasks:read": {"guidance:read"}, "guidance:tasks:write": {"guidance:tasks:write"}}}}}
	}
	if a.tasklyMCP != nil {
		c := *a.tasklyMCP
		c.IntrospectionClientID = a.clientID
		registry.Clients[c.ClientID] = c
	}
	return registry
}

func (a *app) registrySnapshot() resourceRegistry {
	if a.registry != nil {
		return *a.registry
	}
	return a.legacyRegistry()
}

func (a *app) resourcePolicy(client string) *resourceClient {
	policy, ok := a.registrySnapshot().Clients[client]
	if !ok {
		return nil
	}
	return &policy
}

func (a *app) legacyLoginClient(client string) bool {
	if client == a.clientID {
		return true
	}
	_, ok := a.publicClients[client]
	return ok
}
