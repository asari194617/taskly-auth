package main

import "testing"

func TestScopeCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, definition := range scopeCatalog {
		if seen[definition.Name] || !resourceScopePattern.MatchString(definition.Name) ||
			!validText(definition.Description.Japanese, 500) || !validText(definition.Description.English, 500) {
			t.Fatalf("invalid scope definition: %q", definition.Name)
		}
		seen[definition.Name] = true
	}
	for _, name := range []string{tasklyLoginScope, tasklyMCPScope, guidanceReadScope, guidanceBookmarkScope, guidanceTaskReadScope, guidanceTaskWriteScope} {
		if !seen[name] {
			t.Fatalf("missing scope %q", name)
		}
	}
}

func TestValidateScopeSelection(t *testing.T) {
	const resource = "https://calendar.example/mcp"
	const custom = "calendar:read"
	description := scopeDescription{"予定を確認", "View events"}
	current := resourceRegistry{Clients: map[string]resourceClient{
		"calendar": {Resource: resource, Scopes: map[string]scopeDescription{custom: description}},
	}}
	for _, tt := range []struct {
		name, clientID, resource, scope string
		valid                           bool
	}{
		{"built-in on new resource", "new", "https://new.example/mcp", tasklyMCPScope, true},
		{"unknown name", "new", resource, "calendar:typo", false},
		{"reserved login", "new", resource, tasklyLoginScope, false},
		{"exchange only", "new", resource, guidanceTaskReadScope, false},
		{"existing custom scope", "calendar", resource, custom, true},
		{"move existing registration", "calendar", "https://new.example/mcp", custom, true},
		{"reuse custom scope", "new", resource, custom, true},
		{"unrelated custom scope", "new", "https://new.example/mcp", custom, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			edit := resourceRegistry{Clients: map[string]resourceClient{
				tt.clientID: {Resource: tt.resource, Scopes: map[string]scopeDescription{tt.scope: description}},
			}}
			if err := edit.validateScopeSelection(current); (err == nil) != tt.valid {
				t.Fatalf("validateScopeSelection: %v, wanted valid=%v", err, tt.valid)
			}
		})
	}
}
