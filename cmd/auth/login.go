package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type loginInput struct {
	Email     string `json:"email"`
	Password  string `json:"password"`
	Code      string `json:"code"`
	TOTP      string `json:"totp"`
	Recovery  string `json:"recovery_code"`
	Challenge string `json:"auth_challenge"`
}

type loginProof struct {
	authEpoch       uint64
	passwordHash    string
	passwordHashSet bool
	email           string
	totpSecret      string
	passkeyID       string
	passkeyData     string
}

func (a *app) requireUI(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != a.uiURL || r.Header.Get("X-Auth-UI") != "1" {
		oauthError(w, 403, "invalid_origin")
		return false
	}
	return true
}

func (a *app) loginStep(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	if !parseJSON(w, r, &input) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if !validEmail(email) || !strings.HasSuffix(email, "@nagaoka-ct.ac.jp") {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	limited, err := a.authSourceLimited(r, "auth-login-step-source:")
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if limited {
		oauthError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}

	// Return the same step for passwordless, unknown, deleted and blocked accounts.
	// This hint changes navigation only. Login still checks the current account and credentials.
	var passwordStep bool
	err = a.db.QueryRowContext(r.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM users u
			WHERE u.email=? AND BINARY LOWER(u.email)=BINARY ? AND u.is_deleted=0 AND LENGTH(u.hashed_password)>0
			AND NOT EXISTS (
				SELECT 1 FROM blocks b WHERE b.user_id=u.id AND (b.expires_at IS NULL OR b.expires_at>UTC_TIMESTAMP())
			)
		)`, email, email).Scan(&passwordStep)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	step := "mail-code"
	if passwordStep {
		step = "password"
	}
	jsonResponse(w, http.StatusOK, map[string]string{"step": step})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	var input loginInput
	if !parseJSON(w, r, &input) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if !validEmail(email) {
		oauthError(w, 400, "invalid_request")
		return
	}
	var id, authEpoch uint64
	var hash sql.NullString
	var emailAllowed, deleted bool
	err := a.db.QueryRowContext(r.Context(), `SELECT id,auth_epoch,hashed_password,email_code_allowed,is_deleted FROM users WHERE email=?`, email).Scan(&id, &authEpoch, &hash, &emailAllowed, &deleted)
	limited, limitErr := a.authAttemptLimited(r, id)
	if limitErr != nil {
		oauthError(w, 503, "temporarily_unavailable")
		a.alerts.send("Taskly auth rate-limit database failed")
		return
	}
	if limited {
		oauthError(w, 429, "rate_limited")
		return
	}
	if err != nil || deleted || a.blocked(r, id) {
		oauthError(w, 401, "invalid_credentials")
		return
	}
	proof := loginProof{authEpoch: authEpoch, email: email, passwordHashSet: true}
	if hash.Valid {
		proof.passwordHash = hash.String
	}
	if input.TOTP != "" {
		if err := a.db.QueryRowContext(r.Context(), `SELECT secret FROM totp_secrets WHERE user_id=? AND is_active=1`, id).Scan(&proof.totpSecret); err != nil {
			oauthError(w, 401, "invalid_credentials")
			return
		}
	}
	if input.Challenge != "" {
		if input.Password != "" || !a.consumeChallenge(r, input.Challenge, id, authEpoch) {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		if !a.verifySecondFactor(r, id, email, input, emailAllowed) {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		a.finishLoginWithProof(w, r, id, "password_"+secondFactorMethod(input), proof)
		return
	}
	if hash.Valid && hash.String != "" {
		if input.Password == "" || input.Code != "" || input.TOTP != "" || input.Recovery != "" {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(hash.String), []byte(input.Password)) != nil {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		hasMFA := emailAllowed
		var count int
		if err := a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM totp_secrets WHERE user_id=? AND is_active=1`, id).Scan(&count); err != nil {
			oauthError(w, 500, "server_error")
			return
		}
		hasMFA = hasMFA || count > 0
		if err := a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND is_used=0`, id).Scan(&count); err != nil {
			oauthError(w, 500, "server_error")
			return
		}
		hasMFA = hasMFA || count > 0
		if hasMFA {
			challenge, err := randomToken()
			if err != nil {
				oauthError(w, 500, "server_error")
				return
			}
			_, err = a.db.ExecContext(r.Context(), `INSERT INTO auth_challenges (token_hash,user_id,auth_epoch,expires_at) VALUES (?,?,?,?)`, digest(challenge), id, authEpoch, time.Now().UTC().Add(5*time.Minute))
			if err != nil {
				oauthError(w, 500, "server_error")
				return
			}
			jsonResponse(w, 202, map[string]any{"mfa_required": true, "auth_challenge": challenge, "expires_in": 300})
			return
		}
		a.finishLoginWithProof(w, r, id, "password", proof)
		return
	}
	if input.Password != "" || !a.verifySecondFactor(r, id, email, input, emailAllowed) {
		oauthError(w, 401, "invalid_credentials")
		return
	}
	a.finishLoginWithProof(w, r, id, secondFactorMethod(input), proof)
}

// Only call this after verifySecondFactor has accepted exactly one method.
// The method recorded in history is derived from credentials verified by the
// server, never from a client-provided history label.
func secondFactorMethod(input loginInput) string {
	switch {
	case input.Code != "":
		return "email_code"
	case input.TOTP != "":
		return "totp"
	default:
		return "recovery_code"
	}
}

func (a *app) blocked(r *http.Request, id uint64) bool {
	var count int
	err := a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM blocks WHERE user_id=? AND (expires_at IS NULL OR expires_at>UTC_TIMESTAMP())`, id).Scan(&count)
	return err != nil || count > 0
}

func (a *app) consumeChallenge(r *http.Request, challenge string, id, authEpoch uint64) bool {
	result, err := a.db.ExecContext(r.Context(), `DELETE FROM auth_challenges WHERE token_hash=? AND user_id=? AND auth_epoch=? AND expires_at>UTC_TIMESTAMP()`, digest(challenge), id, authEpoch)
	if err != nil {
		return false
	}
	n, _ := result.RowsAffected()
	return n == 1
}

func (a *app) verifySecondFactor(r *http.Request, id uint64, email string, input loginInput, emailAllowed bool) bool {
	methods := 0
	if input.Code != "" {
		methods++
	}
	if input.TOTP != "" {
		methods++
	}
	if input.Recovery != "" {
		methods++
	}
	if methods != 1 {
		return false
	}
	if input.Code != "" && emailAllowed {
		return a.consumeEmailCode(r, id, email, input.Code)
	}
	if input.TOTP != "" {
		tx, err := a.db.BeginTx(r.Context(), nil)
		if err != nil {
			return false
		}
		defer tx.Rollback()
		var currentID uint64
		if err := tx.QueryRowContext(r.Context(), `SELECT id FROM users WHERE id=? AND is_deleted=0 FOR UPDATE`, id).Scan(&currentID); err != nil {
			return false
		}
		var encrypted string
		if err := tx.QueryRowContext(r.Context(), `SELECT secret FROM totp_secrets WHERE user_id=? AND is_active=1 FOR UPDATE`, id).Scan(&encrypted); err != nil {
			return false
		}
		return a.consumeTOTPInTx(r.Context(), tx, id, encrypted, input.TOTP) == nil && tx.Commit() == nil
	}
	if input.Recovery != "" {
		result, err := a.db.ExecContext(r.Context(), `UPDATE recovery_codes SET is_used=1 WHERE user_id=? AND hashed_code=? AND is_used=0`, id, digest(input.Recovery))
		if err != nil {
			return false
		}
		n, _ := result.RowsAffected()
		return n == 1
	}
	return false
}

func osEnv(key string) string { return strings.TrimSpace(env(key, "")) }

func decryptTOTP(encoded, key string) (string, error) {
	if key == "" {
		return "", errors.New("missing TOTP key")
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	return string(plain), err
}

func (a *app) consumeEmailCode(r *http.Request, userID uint64, email, code string) bool {
	if len(code) != 6 {
		return false
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	// Lock the account before its email codes, matching the order used by user
	// updates. A code must never verify an address reassigned to another user.
	var currentEmail string
	var emailAllowed bool
	if err := tx.QueryRowContext(r.Context(), `SELECT email,email_code_allowed FROM users WHERE id=? AND is_deleted=0 FOR UPDATE`, userID).Scan(&currentEmail, &emailAllowed); err != nil || !strings.EqualFold(currentEmail, email) || !emailAllowed {
		return false
	}
	var codeID uint64
	var hashed string
	var expires time.Time
	var consumed, locked sql.NullTime
	var attempts int
	err = tx.QueryRowContext(r.Context(), `SELECT id,hashed_code,expires_at,consumed_at,locked_until,failed_attempts FROM auth_login_codes WHERE user_id=? AND BINARY email=BINARY ? ORDER BY id DESC LIMIT 1 FOR UPDATE`, userID, currentEmail).Scan(&codeID, &hashed, &expires, &consumed, &locked, &attempts)
	if err != nil || consumed.Valid || time.Now().UTC().After(expires) || (locked.Valid && time.Now().UTC().Before(locked.Time)) {
		return false
	}
	if !equal(hashed, digest(code)) {
		attempts++
		if attempts >= 5 {
			_, _ = tx.ExecContext(r.Context(), `UPDATE auth_login_codes SET failed_attempts=?,locked_until=expires_at WHERE id=?`, attempts, codeID)
		} else {
			_, _ = tx.ExecContext(r.Context(), `UPDATE auth_login_codes SET failed_attempts=? WHERE id=?`, attempts, codeID)
		}
		_ = tx.Commit()
		return false
	}
	if _, err := tx.ExecContext(r.Context(), `UPDATE auth_login_codes SET consumed_at=UTC_TIMESTAMP() WHERE id=?`, codeID); err != nil {
		return false
	}
	if _, err := tx.ExecContext(r.Context(), `INSERT INTO auth_email_verifications (user_id,email,verified_at) VALUES (?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE email=VALUES(email),hashed_code=NULL,expires_at=NULL,failed_attempts=0,verified_at=UTC_TIMESTAMP(),requested_at=NULL`, userID, currentEmail); err != nil {
		return false
	}
	return tx.Commit() == nil
}

func (a *app) finishLogin(w http.ResponseWriter, r *http.Request, id uint64, method string) {
	a.finishLoginWithProof(w, r, id, method, loginProof{})
}

func (a *app) finishLoginWithProof(w http.ResponseWriter, r *http.Request, id uint64, method string, proof loginProof) {
	token, err := randomToken()
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	loggedInAt := time.Now().UTC()
	expires := loggedInAt.Add(12 * time.Hour)
	ip, device, ipSource := loginRequestEvidence(r, a.historyTrustedProxyPeer)
	geo := a.resolveLoginLocation(ip, ipSource)
	var city, region, country any
	var geoSource, geoRelease, geoDBSHA256 any
	if geo != nil {
		city, region, country = nilIfEmpty(geo.Location.City), nilIfEmpty(geo.Location.Region), nilIfEmpty(geo.Location.Country)
		geoSource, geoRelease, geoDBSHA256 = geo.Source, geo.Release, geo.SHA256
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		oauthError(w, 500, "server_error")
		a.alerts.send("Taskly auth session storage failed")
		return
	}
	defer tx.Rollback()
	if a.beforeSessionUserLock != nil {
		a.beforeSessionUserLock()
	}
	var deleted bool
	if proof == (loginProof{}) {
		err = tx.QueryRowContext(r.Context(), `SELECT is_deleted FROM users WHERE id=? FOR UPDATE`, id).Scan(&deleted)
	} else {
		var currentHash sql.NullString
		var currentEmail string
		var emailAllowed bool
		var currentEpoch uint64
		err = tx.QueryRowContext(r.Context(), `SELECT is_deleted,auth_epoch,hashed_password,email,email_code_allowed FROM users WHERE id=? FOR UPDATE`, id).Scan(&deleted, &currentEpoch, &currentHash, &currentEmail, &emailAllowed)
		if err == nil && (currentEpoch != proof.authEpoch || (proof.passwordHashSet && currentHash.String != proof.passwordHash) || !strings.EqualFold(currentEmail, proof.email) || (strings.Contains(method, "email_code") && !emailAllowed)) {
			err = sql.ErrNoRows
		}
		if err == nil {
			var blocks int
			err = tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM blocks WHERE user_id=? AND (expires_at IS NULL OR expires_at>UTC_TIMESTAMP())`, id).Scan(&blocks)
			if err == nil && blocks != 0 {
				err = sql.ErrNoRows
			}
		}
		if err == nil && proof.totpSecret != "" {
			var currentSecret string
			err = tx.QueryRowContext(r.Context(), `SELECT secret FROM totp_secrets WHERE user_id=? AND is_active=1`, id).Scan(&currentSecret)
			if err == nil && currentSecret != proof.totpSecret {
				err = sql.ErrNoRows
			}
		}
		if err == nil && proof.passkeyID != "" {
			var currentData string
			err = tx.QueryRowContext(r.Context(), `SELECT public_key FROM passkeys WHERE user_id=? AND credential_id=?`, id, proof.passkeyID).Scan(&currentData)
			if err == nil && currentData != proof.passkeyData {
				err = sql.ErrNoRows
			}
		}
	}
	if err == nil && deleted {
		err = sql.ErrNoRows
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `UPDATE users SET is_registered=1 WHERE id=?`, id)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO auth_sessions (token_hash,user_id,expires_at,created_at) VALUES (?,?,?,?)`, digest(token), id, expires, loggedInAt)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO auth_login_history (user_id,method,logged_in_at,ip_address,geo_city,geo_region,geo_country,user_agent,ip_source,geo_source,geo_db_release,geo_db_sha256) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, id, method, loggedInAt, ip, city, region, country, device, ipSource, geoSource, geoRelease, geoDBSHA256)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			oauthError(w, 401, "invalid_credentials")
			return
		}
		oauthError(w, 500, "server_error")
		a.alerts.send("Taskly auth session storage failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.sessionCookieName(), Value: token, Path: "/", Expires: expires, MaxAge: 12 * 3600, Secure: a.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	jsonResponse(w, 200, map[string]bool{"authenticated": true})
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	if cookie, err := r.Cookie(a.sessionCookieName()); err == nil {
		if _, err := a.db.ExecContext(r.Context(), `DELETE FROM auth_security_codes WHERE session_hash=?`, digest(cookie.Value)); err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		if _, err := a.db.ExecContext(r.Context(), `DELETE FROM auth_sessions WHERE token_hash=?`, digest(cookie.Value)); err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: a.sessionCookieName(), Value: "", Path: "/", MaxAge: -1, Secure: a.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if a.secure {
		// Clear the old host-only cookie after the production name transition.
		http.SetCookie(w, &http.Cookie{Name: "taskly_auth_session", Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	w.WriteHeader(204)
}

func (a *app) requestCode(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	if !parseJSON(w, r, &input) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if !validEmail(email) {
		oauthError(w, 400, "invalid_request")
		return
	}
	var id uint64
	var allowed, deleted bool
	var locale, registeredEmail string
	err := a.db.QueryRowContext(r.Context(), `SELECT id,email,email_code_allowed,is_deleted,notification_lang FROM users WHERE email=?`, email).Scan(&id, &registeredEmail, &allowed, &deleted, &locale)
	limited, limitErr := a.authAttemptLimited(r, id)
	if limitErr != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if limited {
		oauthError(w, 429, "rate_limited")
		return
	}
	if err != nil || !strings.EqualFold(email, registeredEmail) || !allowed || deleted || a.blocked(r, id) {
		w.WriteHeader(202)
		return
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		oauthError(w, 500, "server_error")
		return
	}
	code := fmt.Sprintf("%06d", n.Int64())
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	defer tx.Rollback()
	var currentEmail string
	if err := tx.QueryRowContext(r.Context(), `SELECT email FROM users WHERE id=? AND is_deleted=0 AND email_code_allowed=1 FOR UPDATE`, id).Scan(&currentEmail); err != nil || currentEmail != registeredEmail {
		w.WriteHeader(202)
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO auth_login_codes (user_id,email,hashed_code,expires_at) VALUES (?,?,?,?)`, id, currentEmail, digest(code), time.Now().UTC().Add(10*time.Minute))
	if err != nil {
		oauthError(w, 500, "server_error")
		a.alerts.send("Taskly auth email code storage failed")
		return
	}
	if err := tx.Commit(); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if err := sendMailCode(r.Context(), currentEmail, code, loginCodePurpose, locale); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		a.alerts.send("Taskly auth email delivery failed")
		return
	}
	w.WriteHeader(202)
}

func validEmail(email string) bool {
	if email == "" || len(email) > 255 || strings.ContainsAny(email, "\r\n") {
		return false
	}
	parsed, err := mail.ParseAddress(email)
	return err == nil && parsed.Address == email
}
