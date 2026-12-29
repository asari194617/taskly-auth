package main

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	oidcDiscoveryPath = "/.well-known/openid-configuration"
	oidcJWKSPath      = "/oauth/oidc/jwks"
	oidcTokenPath     = "/oauth/oidc/token"
	oidcUserinfoPath  = "/oauth/oidc/userinfo"
	oidcTokenLifetime = 5 * time.Minute
)

var oidcScopes = []string{"openid", "profile", "email"}

type oidcProvider struct {
	key     *rsa.PrivateKey
	kid     string
	jwk     map[string]string
	origins map[string]bool
}

func (a *app) configureOIDC(encodedKey string) error {
	origins := map[string]bool{}
	enabled := false
	for _, client := range a.publicClients {
		if !client.OIDC {
			continue
		}
		enabled = true
		for _, redirect := range client.redirects() {
			if origin := oidcWebOrigin(redirect); origin != "" {
				origins[origin] = true
			}
		}
	}
	if !enabled {
		return nil
	}
	issuer, err := url.Parse(a.issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil ||
		issuer.Path != "" || issuer.ForceQuery || issuer.RawQuery != "" || strings.Contains(a.issuer, "#") {
		return errors.New("OIDC requires an HTTPS origin as issuer")
	}
	der, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(der) == 0 {
		return errors.New("OIDC requires AUTH_OIDC_SIGNING_KEY as base64-encoded PKCS#8")
	}
	privateKey, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return errors.New("invalid OIDC signing key")
	}
	key, ok := privateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return errors.New("OIDC signing key must be RSA with at least 2048 bits")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return errors.New("invalid OIDC public key")
	}
	hash := sha256.Sum256(publicDER)
	kid := base64.RawURLEncoding.EncodeToString(hash[:])
	a.oidc = &oidcProvider{
		key: key, kid: kid, origins: origins,
		jwk: map[string]string{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		},
	}
	return nil
}

func oidcWebOrigin(redirect string) string {
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	host := u.Host
	if u.Port() == "443" {
		host = strings.TrimSuffix(host, ":443")
	}
	return "https://" + strings.ToLower(host)
}

func (a *app) oidcAvailable() bool {
	return a.oidc != nil && a.ready
}

func (a *app) registerOIDCRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+oidcDiscoveryPath, a.oidcDiscovery)
	mux.HandleFunc("GET "+oidcJWKSPath, a.oidcJWKS)
	mux.HandleFunc("POST "+oidcTokenPath, a.withRegistry((*app).oidcToken))
	mux.HandleFunc("GET "+oidcUserinfoPath, a.withRegistry((*app).oidcUserinfo))
	mux.HandleFunc("POST "+oidcUserinfoPath, a.withRegistry((*app).oidcUserinfo))
}

func (a *app) oidcDiscovery(w http.ResponseWriter, r *http.Request) {
	if !a.oidcAvailable() {
		http.NotFound(w, r)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{
		"issuer":                                         a.issuer,
		"authorization_endpoint":                         a.issuer + "/oauth/authorize",
		"token_endpoint":                                 a.issuer + oidcTokenPath,
		"userinfo_endpoint":                              a.issuer + oidcUserinfoPath,
		"jwks_uri":                                       a.issuer + oidcJWKSPath,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"RS256"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"scopes_supported":                               oidcScopes,
		"claims_supported":                               []string{"iss", "sub", "aud", "iat", "exp", "auth_time", "nonce", "at_hash", "name", "email", "email_verified"},
		"authorization_response_iss_parameter_supported": true,
	})
}

func (a *app) oidcJWKS(w http.ResponseWriter, r *http.Request) {
	if !a.oidcAvailable() {
		http.NotFound(w, r)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{"keys": []map[string]string{a.oidc.jwk}})
}

func (a *app) oidcCORS(w http.ResponseWriter, path, origin string) bool {
	if !a.oidcAvailable() {
		return false
	}
	switch path {
	case oidcDiscoveryPath, oidcJWKSPath:
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	case oidcTokenPath, oidcUserinfoPath:
		if !a.oidc.origins[origin] {
			return false
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Vary", "Origin")
	default:
		return false
	}
	return true
}

func (a *app) oidcClient(clientID string) bool {
	return a.oidcAvailable() && a.publicClients[clientID].OIDC && a.resourcePolicy(clientID) == nil
}

func validOIDCScope(scope string) bool {
	if len(scope) > len("openid profile email") {
		return false
	}
	scopes := strings.Split(scope, " ")
	for i, name := range scopes {
		if !slices.Contains(oidcScopes, name) || slices.Contains(scopes[:i], name) {
			return false
		}
	}
	return slices.Contains(scopes, "openid")
}

type oidcAuthorization struct {
	Nonce    string `json:"nonce,omitempty"`
	Prompt   string `json:"prompt,omitempty"`
	MaxAge   *int64 `json:"max_age,omitempty"`
	Previous string `json:"previous_session,omitempty"`
}

func parseOIDCAuthorization(q url.Values) (*oidcAuthorization, string) {
	for _, field := range []string{"response_type", "response_mode", "code_challenge", "code_challenge_method", "scope", "nonce", "prompt", "max_age"} {
		if len(q[field]) > 1 {
			return nil, "invalid_request"
		}
	}
	if q.Has("request") || q.Has("request_uri") ||
		(q.Has("response_mode") && q.Get("response_mode") != "query") ||
		(q.Has("nonce") && (q.Get("nonce") == "" || len(q.Get("nonce")) > 1024)) {
		return nil, "invalid_request"
	}
	if !validOIDCScope(q.Get("scope")) {
		return nil, "invalid_scope"
	}
	params := &oidcAuthorization{Nonce: q.Get("nonce"), Prompt: q.Get("prompt")}
	if params.Prompt != "" && params.Prompt != "none" && params.Prompt != "login" {
		return nil, "invalid_request"
	}
	if q.Has("max_age") {
		n, err := strconv.ParseUint(q.Get("max_age"), 10, 63)
		if err != nil {
			return nil, "invalid_request"
		}
		seconds := int64(n)
		params.MaxAge = &seconds
	}
	return params, ""
}

func (a *app) failOIDCAuthorization(w http.ResponseWriter, r *http.Request, requestID string, req authorizationRequest, failure string) {
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM oauth_authorization_requests WHERE id_hash=?`, digest(requestID)); err != nil {
		failure = "server_error"
	}
	redirectError(w, r, req.redirectURI, req.state, failure, a.issuer)
}

type oidcGrant struct {
	Nonce    string `json:"nonce,omitempty"`
	AuthTime int64  `json:"auth_time"`
}

func (p *oidcAuthorization) acceptsSession(session browserSession, requestedAt, now time.Time) bool {
	if p.Prompt == "login" || (p.MaxAge != nil && *p.MaxAge == 0) {
		return !session.createdAt.Before(requestedAt.Truncate(time.Second)) && session.hash != p.Previous
	}
	return p.MaxAge == nil || now.Unix()-session.createdAt.Unix() <= *p.MaxAge
}

type oidcQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func oidcClaims(ctx context.Context, db oidcQueryer, userID uint64, scope string) (jwt.MapClaims, error) {
	var email, name string
	var verified bool
	err := db.QueryRowContext(ctx, `SELECT u.email,COALESCE(u.display_name,''),EXISTS (
		SELECT 1 FROM auth_email_verifications v WHERE v.user_id=u.id AND BINARY v.email=BINARY u.email AND v.verified_at IS NOT NULL
	) FROM users u WHERE u.id=? AND u.is_deleted=0`, userID).Scan(&email, &name, &verified)
	if err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{"sub": strconv.FormatUint(userID, 10)}
	scopes := strings.Split(scope, " ")
	emailRequested := slices.Contains(scopes, "email")
	if emailRequested {
		if !verified || !validEmail(email) {
			return nil, sql.ErrNoRows
		}
		claims["email"] = email
		claims["email_verified"] = true
	}
	if slices.Contains(scopes, "profile") {
		name = strings.TrimSpace(name)
		if name == "" && emailRequested {
			name = email
		}
		if name != "" {
			claims["name"] = name
		}
	}
	return claims, nil
}

func (p *oidcProvider) sign(issuer, clientID, access string, grant oidcGrant, claims jwt.MapClaims, now time.Time) (string, error) {
	claims["iss"] = issuer
	claims["aud"] = clientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(oidcTokenLifetime).Unix()
	claims["auth_time"] = grant.AuthTime
	if grant.Nonce != "" {
		claims["nonce"] = grant.Nonce
	}
	hash := sha256.Sum256([]byte(access))
	claims["at_hash"] = base64.RawURLEncoding.EncodeToString(hash[:len(hash)/2])
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = p.kid
	return token.SignedString(p.key)
}

func (a *app) oidcToken(w http.ResponseWriter, r *http.Request) {
	if !a.oidcAvailable() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil || r.URL.RawQuery != "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	for _, field := range []string{"grant_type", "client_id", "code", "code_verifier", "redirect_uri"} {
		if len(r.PostForm[field]) != 1 || r.PostForm.Get(field) == "" {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	id := r.PostForm.Get("client_id")
	redirect := r.PostForm.Get("redirect_uri")
	if r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret") || !a.oidcClient(id) {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != oidcWebOrigin(redirect) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	a.exchangeCode(w, r, id)
}

func (a *app) exchangeOIDCGrant(w http.ResponseWriter, r *http.Request, tx *sql.Tx, userID uint64, clientID, scope, rawGrant string) {
	var grant oidcGrant
	if !validOIDCScope(scope) || json.Unmarshal([]byte(rawGrant), &grant) != nil || grant.AuthTime <= 0 {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	claims, err := oidcClaims(r.Context(), tx, userID, scope)
	if errors.Is(err, sql.ErrNoRows) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	access, err := randomToken()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	idToken, err := a.oidc.sign(a.issuer, clientID, access, grant, claims, time.Now())
	if err != nil || storeAccessToken(r.Context(), tx, userID, clientID, scope, access, nil) != nil || tx.Commit() != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	w.Header().Set("Pragma", "no-cache")
	jsonResponse(w, http.StatusOK, map[string]any{
		"id_token": idToken, "access_token": access, "token_type": "Bearer",
		"expires_in": int(accessTokenLifetime.Seconds()), "scope": scope,
	})
}

func (a *app) oidcUserinfo(w http.ResponseWriter, r *http.Request) {
	if !a.oidcAvailable() {
		http.NotFound(w, r)
		return
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		oauthError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	userID, clientID, scope, _, ok := a.accessToken(r.Context(), parts[1])
	if !ok || !a.oidcClient(clientID) || !validOIDCScope(scope) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		oauthError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !slices.ContainsFunc(a.publicClients[clientID].redirects(), func(uri string) bool {
		return oidcWebOrigin(uri) == origin
	}) {
		oauthError(w, http.StatusForbidden, "invalid_request")
		return
	}
	claims, err := oidcClaims(r.Context(), a.db, userID, scope)
	if errors.Is(err, sql.ErrNoRows) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		oauthError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	jsonResponse(w, http.StatusOK, claims)
}
