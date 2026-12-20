package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
)

const resourceRegistryTable = `CREATE TABLE IF NOT EXISTS oauth_resource_registry (
 id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
 revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
 configuration JSON NULL,
 updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB`

type registryDocument struct {
	Revision uint64 `json:"revision"`
	resourceRegistry
}

func (a *app) ensureResourceRegistry(ctx context.Context) error {
	if _, err := a.db.ExecContext(ctx, resourceRegistryTable); err != nil {
		return err
	}
	if _, err := a.db.ExecContext(ctx, `INSERT IGNORE INTO oauth_resource_registry (id,revision) VALUES (1,0)`); err != nil {
		return err
	}
	_, err := a.db.ExecContext(ctx, registryAdminTable)
	return err
}

func (a *app) registryDocument(ctx context.Context, tx *sql.Tx) (registryDocument, error) {
	var doc registryDocument
	var raw sql.NullString
	query := `SELECT revision,configuration FROM oauth_resource_registry WHERE id=1`
	var row *sql.Row
	if tx != nil {
		row = tx.QueryRowContext(ctx, query+` FOR UPDATE`)
	} else {
		row = a.db.QueryRowContext(ctx, query)
	}
	if err := row.Scan(&doc.Revision, &raw); err != nil {
		return doc, err
	}
	if !raw.Valid && doc.Revision == 0 {
		doc.resourceRegistry = a.legacyRegistry()
	} else {
		if !raw.Valid || json.Unmarshal([]byte(raw.String), &doc.resourceRegistry) != nil || doc.Clients == nil || doc.Backends == nil {
			return doc, errors.New("stored OAuth registry is invalid")
		}
	}
	if err := doc.resourceRegistry.validate(a.clientID, a.publicClients, a.production); err != nil {
		return doc, err
	}
	return doc, nil
}

// Each OAuth request sees one committed snapshot. An unavailable registry
// fails closed for OAuth; existing account login routes retain their behavior.
func (a *app) withRegistry(handler func(*app, http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		doc, err := a.registryDocument(r.Context(), nil)
		if err != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
		requestApp := *a
		requestApp.registry = &doc.resourceRegistry
		requestApp.registryRevision = &doc.Revision
		handler(&requestApp, w, r)
	}
}

// Lock the revision while creating or refreshing a resource grant. This
// orders issuance with registry edits and revocation of replaced policies.
func (a *app) lockRegistryRevision(ctx context.Context, tx *sql.Tx) error {
	if a.registryRevision == nil {
		return nil
	}
	var revision uint64
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM oauth_resource_registry WHERE id=1 FOR SHARE`).Scan(&revision); err != nil {
		return err
	}
	if revision != *a.registryRevision {
		return errors.New("OAuth registry changed during request")
	}
	return nil
}

func (a *app) replaceRegistry(ctx context.Context, doc registryDocument) (uint64, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := a.registryDocument(ctx, tx)
	if err != nil {
		return 0, err
	}
	revision, err := a.replaceRegistryInTx(ctx, tx, current, doc)
	if err != nil {
		return 0, err
	}
	return revision, tx.Commit()
}

var errRegistryRevision = errors.New("OAuth registry revision changed; export the current document before applying")

func (a *app) replaceRegistryInTx(ctx context.Context, tx *sql.Tx, current, doc registryDocument) (uint64, error) {
	if doc.Revision != current.Revision {
		return 0, errRegistryRevision
	}
	if err := doc.resourceRegistry.validate(a.clientID, a.publicClients, a.production); err != nil {
		return 0, err
	}
	changed := map[string]bool{}
	for id, old := range current.Clients {
		if !reflect.DeepEqual(old, doc.Clients[id]) {
			changed[id] = true
		}
	}
	for id, old := range current.Backends {
		if !reflect.DeepEqual(old, doc.Backends[id]) {
			changed[id] = true
		}
	}
	// A newly registered ID should not revive credentials previously issued to
	// an ID that was removed from the registry.
	for id := range doc.Clients {
		if _, exists := current.Clients[id]; !exists {
			changed[id] = true
		}
	}
	for id := range doc.Backends {
		if _, exists := current.Backends[id]; !exists {
			changed[id] = true
		}
	}
	for id := range changed {
		for _, query := range []string{
			`UPDATE oauth_access_tokens SET revoked_at=UTC_TIMESTAMP() WHERE client_id=? AND resource_uri IS NOT NULL AND revoked_at IS NULL`,
			`UPDATE oauth_refresh_tokens SET revoked_at=UTC_TIMESTAMP() WHERE client_id=? AND resource_uri IS NOT NULL AND revoked_at IS NULL`,
			`DELETE FROM oauth_authorization_requests WHERE client_id=? AND resource_uri IS NOT NULL`,
			`DELETE FROM oauth_codes WHERE client_id=? AND resource_uri IS NOT NULL`,
		} {
			if _, err := tx.ExecContext(ctx, query, id); err != nil {
				return 0, err
			}
		}
	}
	encoded, err := json.Marshal(doc.resourceRegistry)
	if err != nil {
		return 0, err
	}
	revision := current.Revision + 1
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_resource_registry SET revision=?,configuration=? WHERE id=1`, revision, encoded); err != nil {
		return 0, err
	}
	return revision, nil
}

// The command is available only to operators with access to the Auth runtime
// and DB credentials.
func (a *app) registryCommand(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) == 2 && (args[0] == "grant-admin" || args[0] == "revoke-admin") {
		return a.registryAdminCommand(ctx, args[0], args[1], output)
	}
	if len(args) != 1 {
		return errors.New("usage: auth oauth-registry export|apply|grant-admin USER|revoke-admin USER")
	}
	switch args[0] {
	case "export":
		doc, err := a.registryDocument(ctx, nil)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(doc)
	case "apply":
		doc, err := decodeRegistry(input)
		if err != nil {
			return err
		}
		revision, err := a.replaceRegistry(ctx, doc)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "OAuth registry revision %d saved\n", revision)
		return err
	default:
		return errors.New("usage: auth oauth-registry export|apply|grant-admin USER|revoke-admin USER")
	}
}
