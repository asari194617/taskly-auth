package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	agentScope         = "taskly:agent:guides"
	agentClaimPath     = "/agent/identity/claim"
	agentCompletePath  = "/agent/identity/claim/complete"
	agentGrantClaim    = "urn:workos:agent-auth:grant-type:claim"
	agentGrantJWT      = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	agentTokenPrefix   = "tlyagt_"
	agentClaimTTL      = 10 * time.Minute
	agentAccessTTL     = 5 * time.Minute
	agentPollInterval  = 10
	agentClaimAttempts = 5
)

type agentConfig struct {
	resource string
	key      []byte
}

func parseAgentConfig(enabled, resource, signingKey string) (*agentConfig, error) {
	if enabled == "0" {
		return nil, nil
	}
	target, err := url.Parse(resource)
	if enabled != "1" || err != nil || target.Scheme != "https" || target.Hostname() == "" ||
		target.User != nil || resource != "https://"+target.Host {
		return nil, errors.New("agent registration requires a canonical HTTPS resource origin")
	}
	key, err := base64.RawURLEncoding.DecodeString(signingKey)
	if err != nil || len(key) < 32 {
		return nil, errors.New("agent registration requires a separate base64url signing key of at least 32 bytes")
	}
	return &agentConfig{resource: resource, key: key}, nil
}

const agentRegistrationsTable = `CREATE TABLE IF NOT EXISTS auth_agent_registrations (
	registration_id CHAR(47) PRIMARY KEY,
	claim_hash CHAR(64) NOT NULL UNIQUE,
	attempt_hash CHAR(64) NOT NULL UNIQUE,
	code_digest CHAR(64) NOT NULL,
	email_digest CHAR(64) NOT NULL,
	failed_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
	claim_expires_at DATETIME NOT NULL,
	last_poll_at DATETIME,
	approved_user_id BIGINT UNSIGNED,
	claim_redeemed_at DATETIME,
	assertion_expires_at DATETIME,
	access_hash CHAR(64) UNIQUE,
	access_expires_at DATETIME,
	revoked_at DATETIME,
	INDEX idx_agent_claim_expiry (claim_expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

func (a *app) agentDigest(label, value string) string {
	mac := hmac.New(sha256.New, a.agent.key)
	_, _ = mac.Write([]byte(label + "\x00" + value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *app) registerAgent(w http.ResponseWriter, r *http.Request) {
	if !a.ready {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var input struct {
		Type      string `json:"type"`
		LoginHint string `json:"login_hint"`
	}
	if !parseJSON(w, r, &input) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.LoginHint))
	if input.Type != "service_auth" || !validEmail(email) {
		oauthError(w, 400, "invalid_request")
		return
	}
	limited, err := a.authSourceLimited(r, "agent-register:")
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if limited {
		w.Header().Set("Retry-After", "60")
		oauthError(w, 429, "slow_down")
		return
	}
	var count int
	if err := a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM auth_agent_registrations`).Scan(&count); err != nil || count >= 10000 {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	registration, err1 := randomToken()
	claim, err2 := randomToken()
	attempt, err3 := randomToken()
	value, err4 := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	registration = "reg_" + registration
	claim = "clm_" + claim
	userCode := fmt.Sprintf("%06d", value.Int64())
	expires := time.Now().UTC().Add(agentClaimTTL).Truncate(time.Second)
	_, err = a.db.ExecContext(r.Context(), `INSERT INTO auth_agent_registrations
		(registration_id,claim_hash,attempt_hash,code_digest,email_digest,claim_expires_at) VALUES (?,?,?,?,?,?)`,
		registration, digest(claim), digest(attempt), a.agentDigest(registration, userCode), a.agentDigest("email", email), expires)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	a.writeAgentClaim(w, registration, claim, attempt, userCode, expires)
}

func (a *app) writeAgentClaim(w http.ResponseWriter, registration, claim, attempt, code string, expires time.Time) {
	jsonResponse(w, 200, map[string]any{
		"registration_id":     registration,
		"registration_type":   "service_auth",
		"claim_url":           a.issuer + agentClaimPath,
		"claim_token":         claim,
		"claim_token_expires": expires,
		"post_claim_scopes":   []string{agentScope},
		"claim": map[string]any{
			"user_code":        code,
			"verification_uri": a.issuer + agentClaimPath + "?attempt=" + url.QueryEscape(attempt),
			"expires_in":       max(0, int(time.Until(expires).Seconds())),
			"interval":         agentPollInterval,
		},
	})
}

func (a *app) restartAgentClaim(w http.ResponseWriter, r *http.Request) {
	if !a.ready {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var input struct {
		Claim string `json:"claim_token"`
		Email string `json:"email"`
	}
	if !parseJSON(w, r, &input) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if !validClaimToken(input.Claim) || !validEmail(email) {
		oauthError(w, 400, "invalid_request")
		return
	}
	limited, err := a.authSourceLimited(r, "agent-register:")
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if limited {
		w.Header().Set("Retry-After", "60")
		oauthError(w, 429, "slow_down")
		return
	}
	var registration string
	var expires time.Time
	err = a.db.QueryRowContext(r.Context(), `SELECT registration_id,claim_expires_at
		FROM auth_agent_registrations WHERE claim_hash=? AND email_digest=? AND approved_user_id IS NULL AND claim_expires_at>UTC_TIMESTAMP()`,
		digest(input.Claim), a.agentDigest("email", email)).Scan(&registration, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		oauthError(w, 400, "invalid_claim_token")
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	attempt, err1 := randomToken()
	value, err2 := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err1 != nil || err2 != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	code := fmt.Sprintf("%06d", value.Int64())
	updated, err := a.db.ExecContext(r.Context(), `UPDATE auth_agent_registrations SET attempt_hash=?,code_digest=?,failed_attempts=0
		WHERE registration_id=? AND approved_user_id IS NULL AND claim_expires_at>UTC_TIMESTAMP()`, digest(attempt), a.agentDigest(registration, code), registration)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if count, err := updated.RowsAffected(); err != nil || count != 1 {
		oauthError(w, 409, "claimed_or_in_flight")
		return
	}
	a.writeAgentClaim(w, registration, input.Claim, attempt, code, expires)
}

type claimView struct {
	Attempt string
	Login   string
	Message string
	Form    bool
}

var agentClaimTemplate = template.Must(template.ParseFS(agentFiles, "agent_claim.html"))

func renderAgentClaim(w http.ResponseWriter, status int, page claimView) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = agentClaimTemplate.Execute(w, page)
}

func (a *app) agentClaimPage(w http.ResponseWriter, r *http.Request) {
	attempt := r.URL.Query().Get("attempt")
	if !a.ready || !challengePattern.MatchString(attempt) {
		renderAgentClaim(w, 400, claimView{Message: "有効な確認リンクをエージェントから取得してください。"})
		return
	}
	if _, ok := a.sessionUser(r); !ok {
		start := a.loginStartURI
		if start == "" {
			start = "https://taskly.iy0306.com/login"
		}
		renderAgentClaim(w, 200, claimView{Login: start, Message: "別のタブで Taskly にログインしてから、このページを再読み込みしてください。"})
		return
	}
	renderAgentClaim(w, 200, claimView{Attempt: attempt, Form: true})
}

func (a *app) completeAgentClaim(w http.ResponseWriter, r *http.Request) {
	fail := claimView{Message: "確認できませんでした。登録に使った Taskly アカウントでログインし、エージェントに表示されたコードを確認してください。"}
	if !a.ready || r.Header.Get("Origin") != a.issuer {
		renderAgentClaim(w, 403, fail)
		return
	}
	if !parseAgentForm(w, r) {
		return
	}
	attempt, code := r.PostForm.Get("attempt"), r.PostForm.Get("user_code")
	userID, ok := a.sessionUser(r)
	if !ok || !challengePattern.MatchString(attempt) || len(code) != 6 {
		renderAgentClaim(w, 403, fail)
		return
	}
	claimed, err := a.confirmClaim(r.Context(), attempt, code, userID)
	if err != nil {
		renderAgentClaim(w, 503, claimView{Message: "登録サービスに接続できませんでした。再試行してください。"})
		return
	}
	if !claimed {
		fail.Attempt = attempt
		fail.Form = true
		renderAgentClaim(w, 403, fail)
		return
	}
	renderAgentClaim(w, 200, claimView{Message: "エージェントを登録しました。エージェントの画面に戻ってください。"})
}

func (a *app) confirmClaim(ctx context.Context, attempt, code string, userID uint64) (bool, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var registration, expectedCode, expectedEmail string
	err = tx.QueryRowContext(ctx, `SELECT registration_id,code_digest,email_digest FROM auth_agent_registrations
		WHERE attempt_hash=? AND claim_expires_at>UTC_TIMESTAMP() AND failed_attempts<? AND approved_user_id IS NULL FOR UPDATE`,
		digest(attempt), agentClaimAttempts).Scan(&registration, &expectedCode, &expectedEmail)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var email string
	err = tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id=? AND is_deleted=0 FOR UPDATE`, userID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !equal(expectedEmail, a.agentDigest("email", strings.ToLower(strings.TrimSpace(email)))) {
		return false, nil
	}
	matched := equal(expectedCode, a.agentDigest(registration, code))
	if matched {
		_, err = tx.ExecContext(ctx, `UPDATE auth_agent_registrations SET approved_user_id=? WHERE registration_id=?`, userID, registration)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE auth_agent_registrations SET failed_attempts=failed_attempts+1 WHERE registration_id=?`, registration)
	}
	if err != nil {
		return false, err
	}
	return matched, tx.Commit()
}
