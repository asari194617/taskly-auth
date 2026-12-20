export interface Scope { ja: string; en: string }
export interface ScopeEntry extends Scope { key: string; name: string; required: boolean }
export interface ScopeSelection {
  mode: "selection";
  entries: ScopeEntry[];
  requiredOrder: string[];
}
export interface ScopeJSON { mode: "json"; scopes: string; required: string }
export type ScopeDraft = ScopeSelection | ScopeJSON;

export function scopeEntry(name: string, labels: Scope, required = false): ScopeEntry {
  return { key: crypto.randomUUID(), name, ...labels, required };
}

export function scopeSelection(scopes: Record<string, Scope>, required: string[]): ScopeSelection {
  return {
    mode: "selection",
    entries: Object.entries(scopes).map(([name, labels]) => scopeEntry(name, labels, required.includes(name))),
    requiredOrder: [...required],
  };
}

function validLabel(value: unknown): value is string {
  return typeof value === "string" && value.trim() === value && value.length > 0 && [...value].length <= 500 && !/[\r\n\0]/.test(value);
}

export function scopeDocument(draft: ScopeDraft): { scopes: Record<string, Scope>; required: string[] } {
  let scopes: Record<string, Scope>;
  let required: string[];
  if (draft.mode === "selection") {
    const names = draft.entries.map(({ name }) => name);
    if (new Set(names).size !== names.length) throw new Error("Duplicate scope");
    scopes = Object.fromEntries(draft.entries.map(({ name, ja, en }) => [name, { ja, en }]));
    const selected = draft.entries.filter((entry) => entry.required).map(({ name }) => name);
    // Keep the stored order of unchanged required scopes so that switching the
    // editor or changing another field does not invalidate their existing grants.
    required = [...draft.requiredOrder.filter((name) => selected.includes(name)), ...selected.filter((name) => !draft.requiredOrder.includes(name))];
  } else {
    const parsed: unknown = JSON.parse(draft.scopes);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid scopes JSON");
    scopes = parsed as Record<string, Scope>;
    required = draft.required.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  }
  for (const [name, labels] of Object.entries(scopes)) {
    if (!/^[A-Za-z0-9._~:/-]{1,128}$/.test(name) || name === "taskly:login" || !labels || typeof labels !== "object" ||
      Object.keys(labels).length !== 2 || !validLabel(labels.ja) || !validLabel(labels.en)) throw new Error("Invalid scope or description");
  }
  if (Object.keys(scopes).length > 32 || new Set(required).size !== required.length || required.join(" ").length > 255 ||
      required.some((name) => !Object.hasOwn(scopes, name))) throw new Error("Invalid required scopes");
  return { scopes, required };
}

export function scopeJSON(draft: ScopeDraft): ScopeJSON {
  const { scopes, required } = scopeDocument(draft);
  return { mode: "json", scopes: JSON.stringify(scopes, null, 2), required: required.join("\n") };
}
