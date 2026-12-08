package main

import (
	"context"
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
	origin := r.Header.Get("Origin")
	// Browsers omit Origin for same-origin GET fetches. Sec-Fetch-Site
	// still identifies the UI when the API and UI share the same origin.
	sameOriginRead := r.Method == http.MethodGet && origin == "" &&
		a.issuer == a.uiURL && r.Header.Get("Sec-Fetch-Site") == "same-origin"
	if (origin != a.uiURL && !sameOriginRead) || r.Header.Get("X-Auth-UI") != "1" {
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

	// The response is a UI hint. Login checks the current account and credentials.
	var hasPassword, emailAllowed, hasTOTP, hasRecovery, hasPasskey bool
	err = a.db.QueryRowContext(r.Context(), `
		SELECT COALESCE(LENGTH(u.hashed_password)>0,0), u.email_code_allowed,
			EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_id=u.id AND t.is_active=1),
			EXISTS (SELECT 1 FROM recovery_codes c WHERE c.user_id=u.id AND c.is_used=0),
			EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id=u.id)
		FROM users u
		WHERE u.email=? AND BINARY LOWER(u.email)=BINARY ? AND u.is_deleted=0
			AND NOT EXISTS (
				SELECT 1 FROM blocks b WHERE b.user_id=u.id AND (b.expires_at IS NULL OR b.expires_at>UTC_TIMESTAMP())
			)`, email, email).Scan(&hasPassword, &emailAllowed, &hasTOTP, &hasRecovery, &hasPasskey)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}

	step := "mail-code"
	methods := make([]string, 0, 3)
	if errors.Is(err, sql.ErrNoRows) {
		methods = append(methods, "code")
	} else if hasPassword {
		step = "password"
	} else {
		methods = append(methods, loginMFAMethods(hasTOTP, emailAllowed, hasRecovery)...)
	}
	if hasPasskey && a.webAuthn != nil {
		methods = append(methods, "passkey")
	}
	jsonResponse(w, http.StatusOK, map[string]any{"step": step, "methods": methods})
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
	if input.Challenge != "" {
		if input.Password != "" || !hash.Valid || hash.String == "" {
			oauthError(w, http.StatusUnauthorized, "login_restart_required")
			return
		}
		a.loginWithFactor(w, r, id, input, proof)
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
		totpSecret, err := activeLoginTOTP(r.Context(), a.db, id)
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		var recoveryAvailable bool
		if err := a.db.QueryRowContext(r.Context(), `SELECT EXISTS (SELECT 1 FROM recovery_codes WHERE user_id=? AND is_used=0)`, id).Scan(&recoveryAvailable); err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		methods := loginMFAMethods(totpSecret.Valid, emailAllowed, recoveryAvailable)
		if len(methods) > 0 {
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
			jsonResponse(w, 202, map[string]any{"mfa_required": true, "auth_challenge": challenge, "expires_in": 300, "methods": methods})
			return
		}
		a.finishLoginWithProof(w, r, id, "password", proof)
		return
	}
	if input.Password != "" {
		oauthError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	a.loginWithFactor(w, r, id, input, proof)
}

const (
	loginChallengeMaxAttempts = 5
	loginCodeExpiryMinutes    = 10
)

var (
	errInvalidLoginFactor = errors.New("invalid login factor")
	errLoginRestart       = errors.New("login challenge expired or exhausted")
)

func loginMFAMethods(totpEnabled, emailAllowed, recoveryAvailable bool) []string {
	var methods []string
	if totpEnabled {
		methods = append(methods, "totp")
	} else if emailAllowed {
		methods = append(methods, "code")
	}
	if recoveryAvailable {
		methods = append(methods, "recovery")
	}
	return methods
}

func activeLoginTOTP(ctx context.Context, db rowQueryer, id uint64) (sql.NullString, error) {
	var encrypted sql.NullString
	err := db.QueryRowContext(ctx, `SELECT secret FROM totp_secrets WHERE user_id=? AND is_active=1`, id).Scan(&encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullString{}, nil
	}
	return encrypted, err
}

func (a *app) loginWithFactor(w http.ResponseWriter, r *http.Request, id uint64, input loginInput, proof loginProof) {
	method, err := a.verifyLoginFactor(r.Context(), id, input, &proof)
	switch {
	case errors.Is(err, errLoginRestart):
		oauthError(w, http.StatusUnauthorized, "login_restart_required")
	case errors.Is(err, errInvalidLoginFactor):
		code := "invalid_credentials"
		if input.Challenge != "" {
			code = "invalid_factor"
		}
		oauthError(w, http.StatusUnauthorized, code)
	case err != nil:
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
	default:
		if input.Challenge != "" {
			method = "password_" + method
		}
		a.finishLoginWithProof(w, r, id, method, proof)
	}
}

func (a *app) blocked(r *http.Request, id uint64) bool {
	var count int
	err := a.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM blocks WHERE user_id=? AND (expires_at IS NULL OR expires_at>UTC_TIMESTAMP())`, id).Scan(&count)
	return err != nil || count > 0
}

func (a *app) verifyLoginFactor(ctx context.Context, id uint64, input loginInput, proof *loginProof) (string, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	// Account settings, credential consumption and challenge updates use the same
	// lock order as security settings changes.
	var emailAllowed bool
	var currentEmail string
	err = tx.QueryRowContext(ctx, `SELECT email,email_code_allowed FROM users WHERE id=? AND auth_epoch=? AND is_deleted=0 FOR UPDATE`, id, proof.authEpoch).Scan(&currentEmail, &emailAllowed)
	if errors.Is(err, sql.ErrNoRows) {
		if input.Challenge != "" {
			return "", errLoginRestart
		}
		return "", errInvalidLoginFactor
	}
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(currentEmail, proof.email) {
		return "", errInvalidLoginFactor
	}

	var attempts int
	challengeHash := digest(input.Challenge)
	if input.Challenge != "" {
		err = tx.QueryRowContext(ctx, `SELECT attempts FROM auth_challenges WHERE token_hash=? AND user_id=? AND auth_epoch=? AND expires_at>UTC_TIMESTAMP() FOR UPDATE`, challengeHash, id, proof.authEpoch).Scan(&attempts)
		if errors.Is(err, sql.ErrNoRows) || attempts >= loginChallengeMaxAttempts {
			return "", errLoginRestart
		}
		if err != nil {
			return "", err
		}
	}

	totpSecret, err := activeLoginTOTP(ctx, tx, id)
	if err != nil {
		return "", err
	}
	method, err := a.consumeLoginFactor(ctx, tx, id, input, currentEmail, emailAllowed, totpSecret)
	if err != nil && !errors.Is(err, errInvalidLoginFactor) {
		return "", err
	}
	if input.Challenge != "" {
		if err == nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash=?`, challengeHash); err != nil {
				return "", err
			}
		} else {
			attempts++
			if _, err := tx.ExecContext(ctx, `UPDATE auth_challenges SET attempts=? WHERE token_hash=?`, attempts, challengeHash); err != nil {
				return "", err
			}
			if attempts >= loginChallengeMaxAttempts {
				err = errLoginRestart
			}
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return "", commitErr
	}
	if method == "totp" {
		proof.totpSecret = totpSecret.String
	}
	return method, err
}

func (a *app) consumeLoginFactor(ctx context.Context, tx *sql.Tx, id uint64, input loginInput, email string, emailAllowed bool, totpSecret sql.NullString) (string, error) {
	switch {
	case input.Code != "" && input.TOTP == "" && input.Recovery == "" && emailAllowed && !totpSecret.Valid:
		return "email_code", consumeEmailCode(ctx, tx, id, email, input.Code)
	case input.TOTP != "" && input.Code == "" && input.Recovery == "" && totpSecret.Valid:
		err := a.consumeTOTPInTx(ctx, tx, id, totpSecret.String, input.TOTP)
		if errors.Is(err, errInvalidTOTP) {
			return "", errInvalidLoginFactor
		}
		return "totp", err
	case input.Recovery != "" && input.Code == "" && input.TOTP == "":
		result, err := tx.ExecContext(ctx, `UPDATE recovery_codes SET is_used=1 WHERE user_id=? AND hashed_code=? AND is_used=0`, id, digest(input.Recovery))
		if err != nil {
			return "", err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return "", err
		}
		if n == 1 {
			return "recovery_code", nil
		}
	}
	return "", errInvalidLoginFactor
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

func consumeEmailCode(ctx context.Context, tx *sql.Tx, userID uint64, currentEmail, code string) error {
	if len(code) != 6 {
		return errInvalidLoginFactor
	}
	var codeID uint64
	var hashed string
	var expires time.Time
	var consumed, locked sql.NullTime
	var attempts int
	err := tx.QueryRowContext(ctx, `SELECT id,hashed_code,expires_at,consumed_at,locked_until,failed_attempts FROM auth_login_codes WHERE user_id=? AND BINARY email=BINARY ? ORDER BY id DESC LIMIT 1 FOR UPDATE`, userID, currentEmail).Scan(&codeID, &hashed, &expires, &consumed, &locked, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return errInvalidLoginFactor
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if consumed.Valid || !now.Before(expires) || (locked.Valid && now.Before(locked.Time)) {
		return errInvalidLoginFactor
	}
	if !equal(hashed, digest(code)) {
		attempts++
		if attempts >= 5 {
			_, err = tx.ExecContext(ctx, `UPDATE auth_login_codes SET failed_attempts=?,locked_until=expires_at WHERE id=?`, attempts, codeID)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE auth_login_codes SET failed_attempts=? WHERE id=?`, attempts, codeID)
		}
		if err != nil {
			return err
		}
		return errInvalidLoginFactor
	}
	if _, err := tx.ExecContext(ctx, `UPDATE auth_login_codes SET consumed_at=UTC_TIMESTAMP() WHERE id=?`, codeID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_email_verifications (user_id,email,verified_at) VALUES (?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE email=VALUES(email),hashed_code=NULL,expires_at=NULL,failed_attempts=0,verified_at=UTC_TIMESTAMP(),requested_at=NULL`, userID, currentEmail)
	return err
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
	ip, device, ipSource := loginRequestEvidence(r, a.historyTrustedProxyPeer, a.historyDirectNginx)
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
	totpSecret, err := activeLoginTOTP(r.Context(), tx, id)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if totpSecret.Valid {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO auth_login_codes (user_id,email,hashed_code,expires_at) VALUES (?,?,?,?)`, id, currentEmail, digest(code), time.Now().UTC().Add(loginCodeExpiryMinutes*time.Minute))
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
