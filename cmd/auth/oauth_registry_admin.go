package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const registryAdminTable = `CREATE TABLE IF NOT EXISTS oauth_registry_admins (
 user_id BIGINT UNSIGNED PRIMARY KEY,
 granted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB`

// Registry administration is granted explicitly by an operator, independently
// of authorization clients and their scopes.
func (a *app) registryAdminCommand(ctx context.Context, action, subject string, output io.Writer) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id uint64
	query := `SELECT id FROM users WHERE email=?`
	var argument any = strings.ToLower(strings.TrimSpace(subject))
	if number, err := strconv.ParseUint(subject, 10, 64); err == nil {
		query, argument = `SELECT id FROM users WHERE id=?`, number
	}
	if action == "grant-admin" {
		query += ` AND is_deleted=0`
	}
	if err := tx.QueryRowContext(ctx, query+` FOR UPDATE`, argument).Scan(&id); err != nil {
		return err
	}
	if action == "grant-admin" {
		_, err = tx.ExecContext(ctx, `INSERT IGNORE INTO oauth_registry_admins (user_id) VALUES (?)`, id)
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM oauth_registry_admins WHERE user_id=?`, id)
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "%s: user %d\n", action, id)
	return err
}

func (a *app) registryAdminUser(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	if !a.requireUI(w, r) {
		return 0, false
	}
	id, _, ok := a.securitySession(w, r)
	if !ok {
		return 0, false
	}
	var admin uint64
	err := a.db.QueryRowContext(r.Context(), `SELECT user_id FROM oauth_registry_admins WHERE user_id=?`, id).Scan(&admin)
	if errors.Is(err, sql.ErrNoRows) {
		oauthError(w, 403, "admin_required")
		return 0, false
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return 0, false
	}
	return id, true
}

// The browser receives registry policies and secret presence indicators only.
// Secret replacements travel in a separate write-only map; empty secret values
// explicitly convert an authorization client to a public client.
type registryView struct {
	registryDocument
	ScopeCatalog                []scopeDefinition `json:"scope_catalog"`
	ConfidentialClients         []string          `json:"confidential_clients"`
	LegacyIntrospectionClientID string            `json:"legacy_introspection_client_id"`
}

type registryEdit struct {
	registryDocument
	ClientSecrets  map[string]string `json:"client_secrets"`
	BackendSecrets map[string]string `json:"backend_secrets"`
}

func (a *app) registryView(doc registryDocument) registryView {
	view := registryView{registryDocument: doc, ScopeCatalog: scopeCatalog, ConfidentialClients: []string{}, LegacyIntrospectionClientID: a.clientID}
	view.Clients = maps.Clone(doc.Clients)
	view.Backends = maps.Clone(doc.Backends)
	for id, client := range doc.Clients {
		if client.SecretSHA256 != "" {
			view.ConfidentialClients = append(view.ConfidentialClients, id)
		}
		client.SecretSHA256 = ""
		view.Clients[id] = client
	}
	sort.Strings(view.ConfidentialClients)
	for id, backend := range doc.Backends {
		backend.SecretSHA256 = ""
		view.Backends[id] = backend
	}
	return view
}

func (a *app) oauthRegistryView(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.registryAdminUser(w, r); !ok {
		return
	}
	doc, err := a.registryDocument(r.Context(), nil)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	jsonResponse(w, 200, a.registryView(doc))
}

func (edit *registryEdit) restoreSecrets(current registryDocument) error {
	validSecret := func(secret string) bool {
		return len(secret) >= 32 && len(secret) <= 1024 && strings.TrimSpace(secret) == secret
	}
	for id, secret := range edit.ClientSecrets {
		if _, exists := edit.Clients[id]; !exists || (secret != "" && !validSecret(secret)) {
			return errors.New("invalid client secret")
		}
	}
	for id, secret := range edit.BackendSecrets {
		if _, exists := edit.Backends[id]; !exists || !validSecret(secret) {
			return errors.New("invalid backend secret")
		}
	}
	for id, client := range edit.Clients {
		if client.SecretSHA256 != "" {
			return errors.New("secret hashes are not accepted")
		}
		client.SecretSHA256 = current.Clients[id].SecretSHA256
		if secret, replace := edit.ClientSecrets[id]; replace {
			client.SecretSHA256 = ""
			if secret != "" {
				client.SecretSHA256 = secretDigest(secret)
			}
		}
		edit.Clients[id] = client
	}
	for id, backend := range edit.Backends {
		if backend.SecretSHA256 != "" {
			return errors.New("secret hashes are not accepted")
		}
		backend.SecretSHA256 = current.Backends[id].SecretSHA256
		if secret, replace := edit.BackendSecrets[id]; replace {
			backend.SecretSHA256 = secretDigest(secret)
		}
		edit.Backends[id] = backend
	}
	return nil
}

func (a *app) oauthRegistrySave(w http.ResponseWriter, r *http.Request) {
	id, ok := a.registryAdminUser(w, r)
	if !ok {
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		oauthError(w, 400, "invalid_request")
		return
	}
	var edit registryEdit
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&edit) != nil || decoder.Decode(new(any)) != io.EOF || edit.Clients == nil || edit.Backends == nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	defer tx.Rollback()
	current, err := a.registryDocument(ctx, tx)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	// Recheck active account, role and session while holding their rows. Account
	// lifecycle changes lock users first, followed by session/role changes.
	var active uint64
	jst := time.Now().In(time.FixedZone("JST", 9*3600))
	err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id=? AND is_deleted=0 AND NOT EXISTS (SELECT 1 FROM blocks WHERE user_id=? AND (expires_at IS NULL OR expires_at>?)) FOR UPDATE`, id, id, jst).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		oauthError(w, 401, "login_required")
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM oauth_registry_admins WHERE user_id=? FOR UPDATE`, id).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		oauthError(w, 403, "admin_required")
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if !a.securityGrantInTx(w, r, tx, id) {
		return
	}
	if edit.Revision != current.Revision {
		oauthError(w, 409, "revision_conflict")
		return
	}
	if err := edit.restoreSecrets(current); err != nil {
		jsonResponse(w, 400, map[string]string{"error": "invalid_registry", "detail": err.Error()})
		return
	}
	if err := edit.resourceRegistry.validate(a.clientID, a.publicClients, a.production); err != nil {
		jsonResponse(w, 400, map[string]string{"error": "invalid_registry", "detail": err.Error()})
		return
	}
	if err := edit.resourceRegistry.validateScopeSelection(current.resourceRegistry); err != nil {
		jsonResponse(w, 400, map[string]string{"error": "invalid_registry", "detail": err.Error()})
		return
	}
	revision, err := a.replaceRegistryInTx(ctx, tx, current, edit.registryDocument)
	if err != nil || tx.Commit() != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	edit.Revision = revision
	log.Printf("OAuth registry revision %d saved by user %d", revision, id)
	jsonResponse(w, 200, a.registryView(edit.registryDocument))
}
