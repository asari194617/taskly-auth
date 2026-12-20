import test from "node:test";
import assert from "node:assert/strict";
import { availableScopeChoices, scopeChoices, scopeDocument, scopeEntry, scopeSelection } from "../src/oauth-registry-scopes.ts";

const scopes = {
  "calendar:read": { ja: "予定を閲覧する", en: "Read events" },
  "calendar:write": { ja: "予定を変更する", en: "Edit events" },
};
const catalog = [
  { name: "taskly:login", service: "taskly", description: { ja: "ログイン", en: "Sign in" }, authorization: false, exchange: false },
  { name: "taskly:mcp", service: "taskly", description: { ja: "課題を管理する", en: "Manage tasks" }, authorization: true, exchange: false },
  { name: "guidance:tasks:read", service: "guidance", description: { ja: "課題を読む", en: "Read tasks" }, authorization: false, exchange: true },
];
const registered = [
  { client_id: "calendar", name: "Calendar", resource: "https://calendar.example/mcp", scopes },
  { client_id: "other", name: "Other", resource: "https://other.example/mcp", scopes: { "other:read": scopes["calendar:read"] } },
];

test("the catalog is available even without any existing clients and excludes reserved and exchange-only scopes", () => {
  assert.deepEqual(scopeChoices(catalog, [], "", ""), [
    { name: "taskly:mcp", labels: catalog[1].description, service: "taskly" },
  ]);
});

test("registered custom scope choices are unique and tied to the resource or original client", () => {
  const choices = scopeChoices(catalog, [
    ...registered, { ...registered[0], client_id: "copy" },
  ], registered[0].resource, "new");
  assert.deepEqual(choices.map(({ name }) => name), ["taskly:mcp", "calendar:read", "calendar:write"]);
  assert.deepEqual(scopeChoices(catalog, registered, "https://new.example/mcp", "calendar").map(({ name }) => name),
    ["taskly:mcp", "calendar:read", "calendar:write"]);
});

test("search finds names and both translations and excludes already chosen scopes", () => {
  const choices = scopeChoices(catalog, registered, registered[0].resource, "new");
  const entries = [scopeEntry("calendar:read", scopes["calendar:read"])];
  assert.deepEqual(availableScopeChoices(choices, entries, "CALENDAR").map(({ name }) => name), ["calendar:write"]);
  assert.deepEqual(availableScopeChoices(choices, entries, "  予定を変更 ").map(({ name }) => name), ["calendar:write"]);
  assert.deepEqual(availableScopeChoices(choices, entries, "Manage tasks").map(({ name }) => name), ["taskly:mcp"]);
  assert.deepEqual(availableScopeChoices(choices, entries, "unknown"), []);
});

test("scope selection preserves descriptions and stored required order", () => {
  const required = ["calendar:write", "calendar:read"];
  assert.deepEqual(scopeDocument(scopeSelection(scopes, required)), { scopes, required });
});

test("scope selection supports optional scopes, additions and required selection", () => {
  const selection = scopeSelection(scopes, ["calendar:read"]);
  selection.entries[0].required = false;
  selection.entries[1].required = true;
  selection.entries.push(scopeEntry("taskly:mcp", catalog[1].description));
  assert.deepEqual(scopeDocument(selection), {
    scopes: { ...scopes, "taskly:mcp": catalog[1].description },
    required: ["calendar:write"],
  });
});

test("selection rejects duplicate, reserved or incomplete scopes before serializing", () => {
  const selection = scopeSelection(scopes, []);
  selection.entries.push(scopeEntry("calendar:read", scopes["calendar:read"]));
  assert.throws(() => scopeDocument(selection), /Duplicate scope/);
  selection.entries.pop();
  selection.entries.push(scopeEntry("taskly:login", catalog[0].description));
  assert.throws(() => scopeDocument(selection), /Invalid scope/);
  selection.entries.pop();
  selection.entries.push(scopeEntry("taskly:mcp", { ja: "", en: "" }));
  assert.throws(() => scopeDocument(selection), /Invalid scope/);
});
