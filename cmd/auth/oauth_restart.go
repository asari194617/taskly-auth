package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

const (
	browserAuthorizationLifetime = 10 * time.Minute
	loginRestartGrace            = 5 * time.Minute
)

func (a *app) loginRestartCookieName() string {
	if a.secure {
		return "__Host-taskly_auth_restart"
	}
	return "taskly_auth_restart"
}

func (a *app) loginRestartBrowser(r *http.Request) string {
	cookie, err := r.Cookie(a.loginRestartCookieName())
	if err != nil || !challengePattern.MatchString(cookie.Value) {
		return ""
	}
	return cookie.Value
}

func (a *app) saveBrowserAuthorization(w http.ResponseWriter, r *http.Request, requestID string, req authorizationRequest) error {
	const insert = `INSERT INTO oauth_authorization_requests (id_hash,client_id,redirect_uri,state_value,code_challenge,scope_value,expires_at,oidc_request) VALUES (?,?,?,?,?,?,?,?)`
	ctx := r.Context()
	idHash := digest(requestID)
	var oidc any
	if req.oidc != nil {
		payload, err := json.Marshal(req.oidc)
		if err != nil {
			return err
		}
		oidc = string(payload)
	}
	args := []any{idHash, req.clientID, req.redirectURI, req.state, req.challenge, req.scope, req.expires, oidc}
	if a.registeredLoginStartURI(req.clientID) == "" {
		_, err := a.db.ExecContext(ctx, insert, args...)
		return err
	}
	browser := a.loginRestartBrowser(r)
	if browser == "" {
		var err error
		browser, err = randomToken()
		if err != nil {
			return err
		}
	}
	expires := req.expires.Add(loginRestartGrace)
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, insert, args...); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oauth_login_restarts (id_hash,client_id,browser_hash,expires_at) VALUES (?,?,?,?)`, idHash, req.clientID, digest(browser), expires); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.loginRestartCookieName(), Value: browser, Path: "/", Expires: expires,
		Secure: a.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (a *app) loginRestartURI(r *http.Request) (string, error) {
	requestID := r.URL.Query().Get("request_id")
	browser := a.loginRestartBrowser(r)
	if !verifierPattern.MatchString(requestID) || browser == "" {
		return "", sql.ErrNoRows
	}
	var clientID string
	err := a.db.QueryRowContext(r.Context(), `SELECT client_id FROM oauth_login_restarts WHERE id_hash=? AND browser_hash=? AND expires_at>UTC_TIMESTAMP()`, digest(requestID), digest(browser)).Scan(&clientID)
	if err != nil {
		return "", err
	}
	uri := a.registeredLoginStartURI(clientID)
	if uri == "" {
		return "", sql.ErrNoRows
	}
	return uri, nil
}

func (a *app) loginRestartStatus(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	if _, err := a.loginRestartURI(r); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			w.WriteHeader(http.StatusNotFound)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) restartLogin(w http.ResponseWriter, r *http.Request) {
	uri, err := a.loginRestartURI(r)
	if err != nil {
		a.redirectToLoginRecovery(w, r, "")
		return
	}
	http.Redirect(w, r, uri, http.StatusSeeOther)
}

func (a *app) redirectToLoginRecovery(w http.ResponseWriter, r *http.Request, requestID string) {
	q := url.Values{"error": {"authorization_expired"}}
	if verifierPattern.MatchString(requestID) {
		q.Set("request_id", requestID)
	}
	http.Redirect(w, r, a.uiURL+"/login?"+q.Encode(), http.StatusSeeOther)
}
