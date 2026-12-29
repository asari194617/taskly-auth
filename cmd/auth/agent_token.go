package main

import (
	"context"
	"database/sql"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func parseAgentForm(w http.ResponseWriter, r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		oauthError(w, 400, "invalid_request")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request")
		return false
	}
	for _, values := range r.PostForm {
		if len(values) != 1 {
			oauthError(w, 400, "invalid_request")
			return false
		}
	}
	return true
}

type agentTokenResponse struct {
	Token     string     `json:"access_token"`
	TokenType string     `json:"token_type"`
	ExpiresIn int        `json:"expires_in"`
	Scope     string     `json:"scope"`
	Assertion string     `json:"identity_assertion,omitempty"`
	Expires   *time.Time `json:"assertion_expires,omitempty"`
}

func (a *app) agentToken(w http.ResponseWriter, r *http.Request, grant string) {
	if !parseAgentForm(w, r) {
		return
	}
	if scope := r.PostForm.Get("scope"); scope != "" && scope != agentScope {
		oauthError(w, 400, "invalid_scope")
		return
	}
	if resource := r.PostForm.Get("resource"); resource != "" && resource != a.agent.resource {
		oauthError(w, 400, "invalid_target")
		return
	}
	if grant == agentGrantClaim {
		a.exchangeAgentClaim(w, r)
		return
	}
	claims := &jwt.RegisteredClaims{}
	value, err := jwt.ParseWithClaims(r.PostForm.Get("assertion"), claims, func(*jwt.Token) (any, error) {
		return a.agent.key, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(a.issuer),
		jwt.WithAudience(a.issuer+"/oauth/token"), jwt.WithExpirationRequired())
	if err != nil || value == nil || !value.Valid || value.Header["typ"] != "taskly-agent+jwt" || !strings.HasPrefix(claims.Subject, "reg_") {
		oauthError(w, 400, "invalid_grant")
		return
	}
	a.issueAgentAccess(w, r, claims.Subject)
}

func validClaimToken(value string) bool {
	return len(value) == 47 && strings.HasPrefix(value, "clm_") && challengePattern.MatchString(value[4:])
}

func (a *app) exchangeAgentClaim(w http.ResponseWriter, r *http.Request) {
	claim := r.PostForm.Get("claim_token")
	if !validClaimToken(claim) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	defer tx.Rollback()
	var registration string
	var expires time.Time
	var lastPoll sql.NullTime
	var approver sql.NullInt64
	var redeemed sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT registration_id,claim_expires_at,last_poll_at,approved_user_id,claim_redeemed_at
		FROM auth_agent_registrations WHERE claim_hash=? AND revoked_at IS NULL FOR UPDATE`, digest(claim)).
		Scan(&registration, &expires, &lastPoll, &approver, &redeemed)
	if errors.Is(err, sql.ErrNoRows) || redeemed.Valid {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	if !now.Before(expires) {
		oauthError(w, 400, "expired_token")
		return
	}
	if lastPoll.Valid && now.Before(lastPoll.Time.Add(agentPollInterval*time.Second)) {
		oauthError(w, 400, "slow_down")
		return
	}
	if !approver.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE auth_agent_registrations SET last_poll_at=? WHERE registration_id=?`, now, registration); err != nil || tx.Commit() != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
		oauthError(w, 400, "authorization_pending")
		return
	}
	if ok, err := agentAccountActive(ctx, tx, approver.Int64); err != nil || !ok {
		oauthError(w, 400, "invalid_grant")
		return
	}
	expires = now.Add(agentClaimTTL)
	assertion := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: a.issuer, Subject: registration, Audience: jwt.ClaimStrings{a.issuer + "/oauth/token"},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expires),
	})
	assertion.Header["typ"] = "taskly-agent+jwt"
	signed, err := assertion.SignedString(a.agent.key)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if _, err := tx.ExecContext(ctx, `UPDATE auth_agent_registrations SET claim_redeemed_at=?,assertion_expires_at=? WHERE registration_id=?`,
		now, expires, registration); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	a.commitAgentToken(w, r, tx, registration, signed, expires)
}

func agentAccountActive(ctx context.Context, tx *sql.Tx, id int64) (bool, error) {
	var active bool
	jst := time.Now().In(time.FixedZone("JST", 9*3600))
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users u WHERE u.id=? AND u.is_deleted=0
		AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.user_id=u.id AND (b.expires_at IS NULL OR b.expires_at>?)))`, id, jst).Scan(&active)
	return active, err
}

func (a *app) issueAgentAccess(w http.ResponseWriter, r *http.Request, registration string) {
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	defer tx.Rollback()
	var approver int64
	err = tx.QueryRowContext(ctx, `SELECT approved_user_id FROM auth_agent_registrations
		WHERE registration_id=? AND assertion_expires_at>UTC_TIMESTAMP() AND approved_user_id IS NOT NULL AND revoked_at IS NULL FOR UPDATE`,
		registration).Scan(&approver)
	if err != nil {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if ok, err := agentAccountActive(ctx, tx, approver); err != nil || !ok {
		oauthError(w, 400, "invalid_grant")
		return
	}
	a.commitAgentToken(w, r, tx, registration, "", time.Time{})
}

func (a *app) commitAgentToken(w http.ResponseWriter, r *http.Request, tx *sql.Tx, id, assertion string, assertionExpiry time.Time) {
	token, err := randomToken()
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	token = agentTokenPrefix + token
	accessExpiry := time.Now().UTC().Add(agentAccessTTL).Truncate(time.Second)
	_, err = tx.ExecContext(r.Context(), `UPDATE auth_agent_registrations SET access_hash=?,access_expires_at=? WHERE registration_id=?`,
		digest(token), accessExpiry, id)
	if err != nil || tx.Commit() != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	response := agentTokenResponse{
		Token: token, TokenType: "Bearer", Scope: agentScope, ExpiresIn: int(agentAccessTTL.Seconds()),
		Assertion: assertion,
	}
	if assertion != "" {
		response.Expires = &assertionExpiry
	}
	jsonResponse(w, 200, response)
}

func (a *app) revokeAgent(w http.ResponseWriter, r *http.Request) {
	if !parseAgentForm(w, r) {
		return
	}
	token := r.PostForm.Get("token")
	if strings.HasPrefix(token, agentTokenPrefix) {
		if _, err := a.db.ExecContext(r.Context(), `UPDATE auth_agent_registrations SET revoked_at=UTC_TIMESTAMP() WHERE access_hash=?`, digest(token)); err != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (a *app) checkAgent(w http.ResponseWriter, r *http.Request) {
	if !a.ready {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], agentTokenPrefix) {
		jsonResponse(w, 200, map[string]bool{"active": false})
		return
	}
	var userID uint64
	err := a.db.QueryRowContext(r.Context(), `SELECT approved_user_id FROM auth_agent_registrations
		WHERE access_hash=? AND access_expires_at>UTC_TIMESTAMP() AND revoked_at IS NULL`, digest(parts[1])).Scan(&userID)
	if err != nil || !a.subjectActive(r.Context(), userID) {
		jsonResponse(w, 200, map[string]bool{"active": false})
		return
	}
	jsonResponse(w, 200, map[string]any{"active": true, "scope": agentScope, "aud": a.agent.resource})
}
