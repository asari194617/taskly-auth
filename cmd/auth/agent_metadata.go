package main

import (
	"embed"
	"fmt"
	"net/http"
)

//go:embed agent_claim.html
var agentFiles embed.FS

func (a *app) registerAgentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth.md", a.agentMarkdown)
	mux.HandleFunc("GET /agent/resource-metadata", a.agentResourceMetadata)
	mux.HandleFunc("POST /agent/identity", a.registerAgent)
	mux.HandleFunc("GET "+agentClaimPath, a.agentClaimPage)
	mux.HandleFunc("POST "+agentClaimPath, a.restartAgentClaim)
	mux.HandleFunc("POST "+agentCompletePath, a.completeAgentClaim)
	mux.HandleFunc("POST /agent/introspect", a.checkAgent)
}

func (a *app) agentResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	if !a.ready {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	jsonResponse(w, 200, map[string]any{
		"resource": a.agent.resource, "authorization_servers": []string{a.issuer},
		"scopes_supported": []string{agentScope}, "bearer_methods_supported": []string{"header"},
	})
}

func (a *app) agentMarkdown(w http.ResponseWriter, r *http.Request) {
	if !a.ready {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = fmt.Fprintf(w, `# Taskly agent registration

## Discover

Read the [protected resource metadata](%s/agent/resource-metadata) and [authorization server metadata](%s/.well-known/oauth-authorization-server).

## Register with service_auth

Ask the account owner for permission and their Taskly email address.
POST JSON to %s/agent/identity with type "service_auth" and login_hint set to the account email address.

~~~json
{"type":"service_auth","login_hint":"<your Taskly account email>"}
~~~
Keep the returned claim_token private. Show the person the claim.verification_uri and claim.user_code.
The person signs into Taskly and confirms that code. If the person loses the link before expiration,
POST the claim_token and email fields as JSON to the claim_endpoint to replace the previous link and code.

## Exchange the claim

Poll %s/oauth/token with an application/x-www-form-urlencoded POST containing
grant_type=urn:workos:agent-auth:grant-type:claim and claim_token.
Use the returned interval, keep waiting on authorization_pending and increase the interval on slow_down.
On success keep the Bearer access_token and identity_assertion private. The token has scope %s and is valid for %s.
To obtain another access token while the assertion is valid, exchange it at the same token endpoint using
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer and assertion.

## Use and revoke

Send Authorization: Bearer <access_token> only to the registered Taskly guide service at %s/a2a/registered.
To revoke the registration, POST the current token as form field token to %s/oauth/revoke.
`, a.issuer, a.issuer, a.issuer, a.issuer, agentScope, a.agent.resource, a.agent.resource, a.issuer)
}
