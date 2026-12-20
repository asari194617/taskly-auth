package main

import "fmt"

const (
	tasklyLoginScope       = "taskly:login"
	tasklyMCPScope         = "taskly:mcp"
	guidanceReadScope      = "guidance:read"
	guidanceBookmarkScope  = "guidance:bookmarks:write"
	guidanceTaskReadScope  = "guidance:tasks:read"
	guidanceTaskWriteScope = "guidance:tasks:write"
)

// The built-in catalog describes scopes implemented by Taskly services,
// including scopes reserved for legacy login and token exchange.
type scopeDefinition struct {
	Name          string           `json:"name"`
	Service       string           `json:"service"`
	Description   scopeDescription `json:"description"`
	Authorization bool             `json:"authorization"`
	Exchange      bool             `json:"exchange"`
}

var scopeCatalog = []scopeDefinition{
	{tasklyLoginScope, "taskly", scopeDescription{"Taskly アカウントでログインする", "Sign in with your Taskly account"}, false, false},
	{tasklyMCPScope, "taskly", scopeDescription{"自分の課題の参照・作成・更新・削除と、自分のプロフィールの参照・表示名・通知言語の変更", "View, create, update and delete your tasks, view your profile, and change your display name and notification language"}, true, false},
	{guidanceReadScope, "guidance", scopeDescription{"企業情報・配布資料・会場マップ・自分のガイダンスタスクを確認する", "View company information, handouts, venue maps, and your guidance tasks"}, true, false},
	{guidanceBookmarkScope, "guidance", scopeDescription{"「気になる」企業を追加・削除する", "Add or remove companies from your favorites"}, true, false},
	{guidanceTaskReadScope, "guidance", scopeDescription{"自分のガイダンスタスクを参照する", "View your guidance tasks"}, false, true},
	{guidanceTaskWriteScope, "guidance", scopeDescription{"自分のガイダンスタスクの完了状態を変更する", "Change completion of your guidance tasks"}, true, true},
}

func builtInScopeDescriptions(names ...string) map[string]scopeDescription {
	descriptions := make(map[string]scopeDescription, len(names))
	for _, definition := range scopeCatalog {
		for _, name := range names {
			if definition.Name == name {
				descriptions[name] = definition.Description
			}
		}
	}
	return descriptions
}

// Web administrators can select built-in authorization scopes or reuse
// scopes already registered for a resource. Operators can still provision
// additional services through the CLI. Existing clients retain their custom
// scopes when editing their registration.
func (r resourceRegistry) validateScopeSelection(current resourceRegistry) error {
	allowed := map[string]bool{}
	for _, definition := range scopeCatalog {
		if definition.Authorization {
			allowed[definition.Name] = true
		}
	}
	registered := map[string]map[string]bool{}
	for _, client := range current.Clients {
		if registered[client.Resource] == nil {
			registered[client.Resource] = map[string]bool{}
		}
		for name := range client.Scopes {
			registered[client.Resource][name] = true
		}
	}
	for id, client := range r.Clients {
		for name := range client.Scopes {
			_, existing := current.Clients[id].Scopes[name]
			if !allowed[name] && !existing && !registered[client.Resource][name] {
				return fmt.Errorf("select a defined scope %q for %q", name, id)
			}
		}
	}
	return nil
}
