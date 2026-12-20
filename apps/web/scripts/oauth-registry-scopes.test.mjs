import test from "node:test";
import assert from "node:assert/strict";
import { scopeDocument, scopeEntry, scopeJSON, scopeSelection } from "../src/oauth-registry-scopes.ts";

const scopes = {
  "calendar:read": { ja: "予定を閲覧する", en: "Read events" },
  "calendar:write": { ja: "予定を変更する", en: "Edit events" },
};

test("scope selection and JSON preserve descriptions and the stored required order", () => {
  const required = ["calendar:write", "calendar:read"];
  const selection = scopeSelection(scopes, required);
  assert.deepEqual(scopeDocument(selection), { scopes, required });
  const advanced = scopeJSON(selection);
  assert.deepEqual(scopeDocument(advanced), { scopes, required });
  const restored = scopeDocument(advanced);
  assert.deepEqual(scopeDocument(scopeSelection(restored.scopes, restored.required)), { scopes, required });
});

test("scope selection supports non-required scopes, additions and required selection", () => {
  const selection = scopeSelection(scopes, ["calendar:read"]);
  selection.entries[0].required = false;
  selection.entries[1].required = true;
  selection.entries.push(scopeEntry("calendar:share", { ja: "共有する", en: "Share" }));
  assert.deepEqual(scopeDocument(selection), {
    scopes: { ...scopes, "calendar:share": { ja: "共有する", en: "Share" } },
    required: ["calendar:write"],
  });
});

test("selection rejects duplicate or incomplete scopes before serializing", () => {
  const selection = scopeSelection(scopes, []);
  selection.entries.push(scopeEntry("calendar:read", scopes["calendar:read"]));
  assert.throws(() => scopeJSON(selection), /Duplicate scope/);
  selection.entries.pop();
  selection.entries.push(scopeEntry("", { ja: "", en: "" }));
  assert.throws(() => scopeJSON(selection), /Invalid scope/);
});

test("JSON mode rejects invalid shape, unknown fields and unregistered required scopes", () => {
  for (const input of ["[{}]", '{"calendar:read":{"ja":"Read","en":"Read","unknown":true}}', '{"calendar:read":null}']) {
    assert.throws(() => scopeDocument({ mode: "json", scopes: input, required: "" }));
  }
  assert.throws(() => scopeDocument({ mode: "json", scopes: JSON.stringify(scopes), required: "calendar:unknown" }), /Invalid required scopes/);
});
