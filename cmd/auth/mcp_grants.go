package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (a *app) storeMCPTokenSet(ctx context.Context, tx *sql.Tx, uid uint64, client, scope, resource, access, refresh, family string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO oauth_access_tokens (token_hash,family_id,user_id,client_id,scope_value,resource_uri,expires_at) VALUES (?,?,?,?,?,?,?)`, digest(access), family, uid, client, scope, resource, time.Now().UTC().Add(15*time.Minute))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO oauth_refresh_tokens (token_hash,family_id,user_id,client_id,scope_value,resource_uri,expires_at) VALUES (?,?,?,?,?,?,?)`, digest(refresh), family, uid, client, scope, resource, time.Now().UTC().Add(30*24*time.Hour))
	return err
}

func (a *app) exchangeMCPCode(w http.ResponseWriter, r *http.Request, authenticatedClient string) {
	policy := a.resourcePolicy(authenticatedClient)
	if policy == nil || !singleResource(r.Form, policy.Resource) || !verifierPattern.MatchString(r.Form.Get("code_verifier")) || !verifierPattern.MatchString(r.Form.Get("code")) {
		oauthError(w, 400, "invalid_request")
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	defer tx.Rollback()
	if err := a.lockRegistryRevision(r.Context(), tx); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var uid uint64
	var client, redirect, challenge, scope, resource string
	var expires time.Time
	var used sql.NullTime
	err = tx.QueryRowContext(r.Context(), `SELECT user_id,client_id,redirect_uri,code_challenge,scope_value,resource_uri,expires_at,used_at FROM oauth_codes WHERE code_hash=? FOR UPDATE`, digest(r.Form.Get("code"))).Scan(&uid, &client, &redirect, &challenge, &scope, &resource, &expires, &used)
	canonical, valid := policy.scopes(scope)
	h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	requestRedirect := r.Form.Get("redirect_uri")
	if err != nil || used.Valid || !expires.After(time.Now().UTC()) || client != authenticatedClient ||
		!policy.redirectAllowed(redirect) || (requestRedirect != "" && requestRedirect != redirect) ||
		resource != policy.Resource || !valid || canonical != scope || !equal(base64.RawURLEncoding.EncodeToString(h[:]), challenge) || !a.subjectActive(r.Context(), uid) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if _, err = tx.ExecContext(r.Context(), `UPDATE oauth_codes SET used_at=UTC_TIMESTAMP() WHERE code_hash=?`, digest(r.Form.Get("code"))); err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	access, refresh, family, err := newTokenSet()
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	if a.storeMCPTokenSet(r.Context(), tx, uid, client, scope, resource, access, refresh, family) != nil || tx.Commit() != nil {
		oauthError(w, 500, "server_error")
		return
	}
	writeTokens(w, access, refresh, scope)
}

func (a *app) refreshMCP(w http.ResponseWriter, r *http.Request, authenticatedClient string) {
	policy := a.resourcePolicy(authenticatedClient)
	if policy == nil || !singleResource(r.Form, policy.Resource) || !verifierPattern.MatchString(r.Form.Get("refresh_token")) {
		oauthError(w, 400, "invalid_request")
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	defer tx.Rollback()
	if err := a.lockRegistryRevision(r.Context(), tx); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var uid uint64
	var client, scope, resource, family string
	var expires time.Time
	var used, revoked sql.NullTime
	err = tx.QueryRowContext(r.Context(), `SELECT user_id,client_id,scope_value,resource_uri,family_id,expires_at,used_at,revoked_at FROM oauth_refresh_tokens WHERE token_hash=? FOR UPDATE`, digest(r.Form.Get("refresh_token"))).Scan(&uid, &client, &scope, &resource, &family, &expires, &used, &revoked)
	canonical, valid := policy.scopes(scope)
	if err != nil || client != authenticatedClient || resource != policy.Resource || !valid || canonical != scope || revoked.Valid || !expires.After(time.Now().UTC()) || !a.subjectActive(r.Context(), uid) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if used.Valid {
		if revokeFamily(r.Context(), tx, family) != nil || tx.Commit() != nil {
			oauthError(w, 500, "server_error")
			return
		}
		oauthError(w, 400, "invalid_grant")
		return
	}
	if requested := r.Form.Get("scope"); requested != "" {
		reduced, ok := policy.scopes(requested)
		if !ok {
			oauthError(w, 400, "invalid_scope")
			return
		}
		for _, candidate := range strings.Fields(reduced) {
			if !hasMCPScope(scope, candidate) {
				oauthError(w, 400, "invalid_scope")
				return
			}
		}
		scope = reduced
	}
	if _, err = tx.ExecContext(r.Context(), `UPDATE oauth_refresh_tokens SET used_at=UTC_TIMESTAMP() WHERE token_hash=?`, digest(r.Form.Get("refresh_token"))); err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	access, refresh, _, err := newTokenSet()
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	if a.storeMCPTokenSet(r.Context(), tx, uid, client, scope, resource, access, refresh, family) != nil || tx.Commit() != nil {
		oauthError(w, 500, "server_error")
		return
	}
	writeTokens(w, access, refresh, scope)
}

type mcpTokenDetails struct {
	uid                                         uint64
	client, scope, resource, family, parentHash string
	expires                                     time.Time
}

func (a *app) mcpToken(ctx context.Context, token string) (mcpTokenDetails, bool) {
	var d mcpTokenDetails
	var parent sql.NullString
	jst := time.Now().In(time.FixedZone("JST", 9*3600))
	err := a.db.QueryRowContext(ctx, `SELECT t.user_id,t.client_id,t.scope_value,t.resource_uri,t.family_id,t.parent_token_hash,t.expires_at FROM oauth_access_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>UTC_TIMESTAMP() AND u.is_deleted=0 AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.user_id=u.id AND (b.expires_at IS NULL OR b.expires_at>?))`, digest(token), jst).Scan(&d.uid, &d.client, &d.scope, &d.resource, &d.family, &parent, &d.expires)
	d.parentHash = parent.String
	return d, err == nil
}

func (a *app) exchangeMCPToken(w http.ResponseWriter, r *http.Request) {
	principal, secret, hasCredentials := clientCredentials(r, true)
	backend, registered := a.registrySnapshot().Backends[principal]
	if !hasCredentials || !registered || !equal(secretDigest(secret), backend.SecretSHA256) {
		w.Header().Set("WWW-Authenticate", `Basic realm="taskly-auth"`)
		oauthError(w, 401, "invalid_client")
		return
	}
	target := r.Form.Get("resource")
	if !singleResource(r.Form, target) || target == "" || r.Form.Get("audience") != "" || r.Form.Get("subject_token_type") != mcpAccessTokenType || (r.Form.Get("requested_token_type") != "" && r.Form.Get("requested_token_type") != mcpAccessTokenType) || r.Form.Get("actor_token") != "" || r.Form.Get("actor_token_type") != "" {
		oauthError(w, 400, "invalid_target")
		return
	}
	scope := r.Form.Get("scope")
	// Reject unregistered targets and scopes even before looking up a token.
	targetKnown, scopeKnown := false, false
	for _, rule := range backend.Exchanges {
		if rule.TargetResource == target {
			targetKnown = true
			if _, exists := rule.Scopes[scope]; exists {
				scopeKnown = true
			}
		}
	}
	if !targetKnown {
		oauthError(w, 400, "invalid_target")
		return
	}
	if !scopeKnown {
		oauthError(w, 400, "invalid_scope")
		return
	}
	if !verifierPattern.MatchString(r.Form.Get("subject_token")) {
		oauthError(w, 400, "invalid_request")
		return
	}
	parent, live := a.mcpToken(r.Context(), r.Form.Get("subject_token"))
	policy := a.resourcePolicy(parent.client)
	exchange := backend.exchangeFor(parent.client, target)
	if !live || policy == nil || parent.resource != policy.Resource || parent.parentHash != "" || exchange == nil || !exchange.permits(*policy, scope, parent.scope) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	expires := mcpExchangeExpiry(time.Now(), parent.expires)
	seconds := int64(time.Until(expires) / time.Second)
	if seconds < 1 {
		oauthError(w, 400, "invalid_grant")
		return
	}
	token, err := randomToken()
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	defer tx.Rollback()
	if err := a.lockRegistryRevision(r.Context(), tx); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO oauth_access_tokens (token_hash,family_id,user_id,client_id,scope_value,resource_uri,parent_token_hash,expires_at) VALUES (?,?,?,?,?,?,?,?)`, digest(token), parent.family, parent.uid, principal, scope, target, digest(r.Form.Get("subject_token")), expires)
	if err != nil || tx.Commit() != nil {
		oauthError(w, 500, "server_error")
		return
	}
	jsonResponse(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "issued_token_type": mcpAccessTokenType, "expires_in": seconds, "scope": scope})
}

func mcpExchangeExpiry(now, parentExpiry time.Time) time.Time {
	expires := now.UTC().Add(time.Minute)
	if parentExpiry.Before(expires) {
		expires = parentExpiry
	}
	// DATETIME(0) rounds fractional seconds on insert. Floor before storage so
	// the persisted/introspected deadline never exceeds either lifetime bound.
	return expires.UTC().Truncate(time.Second)
}

func (a *app) introspectWithMCP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	principal := a.introspectionPrincipal(r)
	if principal == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="taskly-auth"`)
		oauthError(w, 401, "invalid_client")
		return
	}
	inactive := func() { jsonResponse(w, 200, map[string]bool{"active": false}) }
	uid, client, scope, expires, ok := a.accessToken(r.Context(), r.Form.Get("token"))
	if !ok {
		inactive()
		return
	}
	claims := map[string]any{"active": true, "client_id": client, "sub": strconv.FormatUint(uid, 10), "scope": scope, "aud": "taskly-api", "iss": a.issuer, "exp": expires.Unix(), "token_type": "Bearer"}
	policy := a.resourcePolicy(client)
	backend, isBackend := a.registrySnapshot().Backends[client]
	if policy == nil && !isBackend {
		if principal != a.clientID || !a.legacyLoginClient(client) || scope != tasklyLoginScope {
			inactive()
			return
		}
		jsonResponse(w, 200, claims)
		return
	}
	d, live := a.mcpToken(r.Context(), r.Form.Get("token"))
	if !live || d.uid != uid || d.client != client || d.scope != scope {
		inactive()
		return
	}
	if policy != nil {
		canonical, valid := policy.scopes(scope)
		if principal != policy.IntrospectionClientID || d.resource != policy.Resource || d.parentHash != "" || !valid || canonical != scope {
			inactive()
			return
		}
	} else {
		// A backend may have multiple source clients and targets. Only rules for
		// the authenticated target principal are considered, and the parent is
		// revalidated against the exact same rule before the child is disclosed.
		possible := false
		for _, rule := range backend.Exchanges {
			if rule.TargetResource == d.resource && rule.TargetIntrospectionClientID == principal {
				if _, ok := rule.Scopes[scope]; ok {
					possible = true
					break
				}
			}
		}
		if !possible || d.parentHash == "" {
			inactive()
			return
		}
		var parent mcpTokenDetails
		var revoked sql.NullTime
		err := a.db.QueryRowContext(r.Context(), `SELECT user_id,client_id,scope_value,resource_uri,family_id,expires_at,revoked_at FROM oauth_access_tokens WHERE token_hash=?`, d.parentHash).Scan(&parent.uid, &parent.client, &parent.scope, &parent.resource, &parent.family, &parent.expires, &revoked)
		source := a.resourcePolicy(parent.client)
		rule := backend.exchangeFor(parent.client, d.resource)
		if err != nil || revoked.Valid || !parent.expires.After(time.Now().UTC()) || parent.uid != uid || parent.family != d.family || source == nil || source.Resource != parent.resource || rule == nil || rule.TargetIntrospectionClientID != principal || !rule.permits(*source, scope, parent.scope) || expires.After(parent.expires) {
			inactive()
			return
		}
		claims["act"] = map[string]string{"sub": client}
		claims["original_client_id"] = parent.client
		claims["original_resource"] = parent.resource
	}
	claims["aud"] = d.resource
	jsonResponse(w, 200, claims)
}
