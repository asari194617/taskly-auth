package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestLoginMFAMethods(t *testing.T) {
	for _, test := range []struct {
		name                  string
		totp, email, recovery bool
		want                  []string
	}{
		{"password only", false, false, false, nil},
		{"email only", false, true, false, []string{"code"}},
		{"TOTP before email", true, true, true, []string{"totp", "recovery"}},
		{"recovery only", false, false, true, []string{"recovery"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := loginMFAMethods(test.totp, test.email, test.recovery); !slices.Equal(got, test.want) {
				t.Fatalf("methods = %v, want %v", got, test.want)
			}
		})
	}
}

func loginFlowTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("AUTH_DSN")
	if dsn == "" {
		t.Skip("AUTH_DSN is required for the local MySQL integration test")
	}
	config, err := mysql.ParseDSN(dsn)
	if err != nil || config.Net != "tcp" || config.Addr != "127.0.0.1:3307" || config.DBName != "taskly_auth" {
		t.Fatal("login flow test requires the local development database")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestLoginChallengeAttemptLimitOnMySQL(t *testing.T) {
	db := loginFlowTestDB(t)
	a := &app{db: db}
	ctx := t.Context()
	if err := a.ensureOAuthSchema(ctx); err != nil {
		t.Fatal(err)
	}

	token, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	email := token + "@example.test"
	result, err := db.ExecContext(ctx, `INSERT INTO users (email,email_code_allowed) VALUES (?,0)`, email)
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, id)
		_, _ = db.Exec(`DELETE FROM auth_challenges WHERE user_id=?`, id)
		_, _ = db.Exec(`DELETE FROM users WHERE id=?`, id)
	})

	const valid = "unused-recovery-code"
	if _, err := db.ExecContext(ctx, `INSERT INTO recovery_codes (user_id,hashed_code) VALUES (?,?)`, id, digest(valid)); err != nil {
		t.Fatal(err)
	}
	for _, challenge := range []struct {
		token   string
		expires time.Time
	}{
		{token, time.Now().UTC().Add(time.Minute)},
		{token + "-expired", time.Now().UTC().Add(-time.Minute)},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO auth_challenges (token_hash,user_id,expires_at) VALUES (?,?,?)`, digest(challenge.token), id, challenge.expires); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(challenge, code string) error {
		_, err := a.verifyLoginFactor(ctx, uint64(id), loginInput{Challenge: challenge, Recovery: code}, &loginProof{email: email})
		return err
	}
	for i := 1; i < loginChallengeMaxAttempts; i++ {
		if err := verify(token, "incorrect"); !errors.Is(err, errInvalidLoginFactor) {
			t.Fatalf("attempt %d error = %v, want invalid factor", i, err)
		}
	}
	if err := verify(token, "incorrect"); !errors.Is(err, errLoginRestart) {
		t.Fatalf("final failed attempt error = %v, want restart", err)
	}
	for _, challenge := range []string{token, token + "-expired"} {
		if err := verify(challenge, valid); !errors.Is(err, errLoginRestart) {
			t.Fatalf("closed challenge error = %v, want restart", err)
		}
	}
	var used bool
	if err := db.QueryRowContext(ctx, `SELECT is_used FROM recovery_codes WHERE user_id=?`, id).Scan(&used); err != nil || used {
		t.Fatalf("recovery code consumed by a closed challenge: used=%t err=%v", used, err)
	}
}

func TestLoginStepReturnsConfiguredMethodsOnMySQL(t *testing.T) {
	db := loginFlowTestDB(t)
	a := &app{db: db, uiURL: "http://localhost:3068", webAuthn: &webauthn.WebAuthn{}}
	ctx := t.Context()
	if err := a.ensureOAuthSchema(ctx); err != nil {
		t.Fatal(err)
	}
	token, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	email := strings.ToLower(token) + "@nagaoka-ct.ac.jp"
	exec := func(query string, args ...any) sql.Result {
		t.Helper()
		result, err := db.ExecContext(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	id, err := exec(`INSERT INTO users (email) VALUES (?)`, email).LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM passkeys WHERE user_id=?`,
			`DELETE FROM totp_secrets WHERE user_id=?`,
			`DELETE FROM recovery_codes WHERE user_id=?`,
			`DELETE FROM users WHERE id=?`,
		} {
			_, _ = db.Exec(statement, id)
		}
	})
	assertStep := func(address, step string, methods ...string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"email": address})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/auth/login/step", strings.NewReader(string(body)))
		r.Header.Set("Origin", a.uiURL)
		r.Header.Set("X-Auth-UI", "1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.loginStep(w, r)
		var payload struct {
			Step    string   `json:"step"`
			Methods []string `json:"methods"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil ||
			payload.Step != step || payload.Methods == nil || !slices.Equal(payload.Methods, methods) {
			t.Fatalf("want %s %v, got %d %s", step, methods, w.Code, w.Body)
		}
	}
	assertStep(email, "mail-code", "code")
	exec(`INSERT INTO totp_secrets (user_id,secret,is_active) VALUES (?,'fixture',1)`, id)
	assertStep(email, "mail-code", "totp")
	exec(`INSERT INTO passkeys (user_id,credential_id,public_key,sign_count) VALUES (?,?, 'fixture',0)`, id, token)
	exec(`INSERT INTO recovery_codes (user_id,hashed_code) VALUES (?,?)`, id, digest(token))
	assertStep(email, "mail-code", "totp", "recovery", "passkey")
	exec(`UPDATE recovery_codes SET is_used=1 WHERE user_id=?`, id)
	exec(`UPDATE totp_secrets SET is_active=0 WHERE user_id=?`, id)
	exec(`UPDATE users SET email_code_allowed=0 WHERE id=?`, id)
	assertStep(email, "mail-code", "passkey")
	exec(`UPDATE users SET hashed_password='fixture' WHERE id=?`, id)
	assertStep(email, "password", "passkey")
	exec(`UPDATE users SET is_deleted=1 WHERE id=?`, id)
	assertStep(email, "mail-code", "code")
	assertStep("missing-"+email, "mail-code", "code")
}
