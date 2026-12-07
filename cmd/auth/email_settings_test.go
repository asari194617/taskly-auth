package main

import (
	"database/sql"
	"testing"
)

func TestDisablingEmailCodeKeepsPrimaryLoginMethod(t *testing.T) {
	for _, test := range []struct {
		name     string
		hash     sql.NullString
		passkeys int
		totp     bool
		want     bool
	}{
		{"none", sql.NullString{}, 0, false, false},
		{"empty hash", sql.NullString{Valid: true}, 0, false, false},
		{"password", sql.NullString{String: "bcrypt-hash", Valid: true}, 0, false, true},
		{"passkey", sql.NullString{}, 1, false, true},
		{"authenticator", sql.NullString{}, 0, true, true},
	} {
		if got := hasPrimaryLoginMethod(test.hash, test.passkeys, test.totp); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}
