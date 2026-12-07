package main

import (
	"database/sql"
	"net/http"
	"strconv"
)

func hasPrimaryLoginMethod(hash sql.NullString, passkeyCount int, totpEnabled bool) bool {
	return (hash.Valid && hash.String != "") || passkeyCount > 0 || totpEnabled
}

func (a *app) emailCodeSettings(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	id, ok := a.sessionUser(r)
	if !ok {
		oauthError(w, 401, "login_required")
		return
	}
	var enabled bool
	if err := a.db.QueryRowContext(r.Context(), `SELECT email_code_allowed FROM users WHERE id=? AND is_deleted=0`, id).Scan(&enabled); err != nil {
		a.emailSettingsStorageError(w)
		return
	}
	jsonResponse(w, 200, map[string]bool{"enabled": enabled})
}

func (a *app) updateEmailCodeSettings(w http.ResponseWriter, r *http.Request) {
	if !a.requireUI(w, r) {
		return
	}
	id, ok := a.securitySettingsUser(w, r)
	if !ok {
		return
	}
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if !parseJSON(w, r, &input) {
		return
	}
	if input.Enabled == nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	limited, err := a.rateLimited(r.Context(), "email-settings:"+strconv.FormatUint(id, 10))
	if err != nil {
		a.emailSettingsStorageError(w)
		return
	}
	if limited {
		oauthError(w, 429, "rate_limited")
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		a.emailSettingsStorageError(w)
		return
	}
	defer tx.Rollback()
	var hash sql.NullString
	var email string
	var current bool
	if err := tx.QueryRowContext(r.Context(), `SELECT hashed_password,email,email_code_allowed FROM users WHERE id=? AND is_deleted=0 FOR UPDATE`, id).Scan(&hash, &email, &current); err != nil {
		a.emailSettingsStorageError(w)
		return
	}
	if !a.securitySettingsGrantInTx(w, r, tx, id) {
		return
	}
	if current == *input.Enabled {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !*input.Enabled {
		totpSecret, err := activeLoginTOTP(r.Context(), tx, id)
		if err != nil {
			a.emailSettingsStorageError(w)
			return
		}
		if !hasPrimaryLoginMethod(hash, 0, totpSecret.Valid) {
			var passkeyAvailable bool
			err = tx.QueryRowContext(r.Context(), `SELECT EXISTS (SELECT 1 FROM passkeys WHERE user_id=?)`, id).Scan(&passkeyAvailable)
			if err != nil {
				a.emailSettingsStorageError(w)
				return
			}
			if !passkeyAvailable {
				oauthError(w, 409, "last_login_method")
				return
			}
		}
	}
	if _, err := tx.ExecContext(r.Context(), `UPDATE users SET email_code_allowed=?,auth_epoch=auth_epoch+1 WHERE id=?`, *input.Enabled, id); err != nil {
		a.emailSettingsStorageError(w)
		return
	}
	if !*input.Enabled {
		if _, err := tx.ExecContext(r.Context(), `UPDATE auth_login_codes SET consumed_at=UTC_TIMESTAMP() WHERE email=? AND consumed_at IS NULL`, email); err != nil {
			a.emailSettingsStorageError(w)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		a.emailSettingsStorageError(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) emailSettingsStorageError(w http.ResponseWriter) {
	a.alerts.send("Taskly auth email code setting storage failed")
	oauthError(w, 503, "temporarily_unavailable")
}
