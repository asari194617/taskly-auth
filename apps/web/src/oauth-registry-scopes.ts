export interface Scope { ja: string; en: string }
export interface ScopeDefinition {
  name: string; service: string; description: Scope; authorization: boolean; exchange: boolean;
}
export interface ScopeChoice { name: string; labels: Scope; service: string }
export interface ScopeEntry extends Scope { key: string; name: string; required: boolean }
export interface ScopeSelection {
  entries: ScopeEntry[];
  requiredOrder: string[];
}

export function scopeEntry(name: string, labels: Scope, required = false): ScopeEntry {
  return { key: crypto.randomUUID(), name, ...labels, required };
}

export function scopeSelection(scopes: Record<string, Scope>, required: string[]): ScopeSelection {
  return {
    entries: Object.entries(scopes).map(([name, labels]) => scopeEntry(name, labels, required.includes(name))),
    requiredOrder: [...required],
  };
}

export function scopeChoices(catalog: ScopeDefinition[], registered: { client_id: string; name: string; resource: string; scopes: Record<string, Scope> }[],
  resource: string, clientID: string): ScopeChoice[] {
  const choices = new Map<string, ScopeChoice>();
  for (const definition of catalog) {
    if (definition.authorization) choices.set(definition.name, { name: definition.name, labels: definition.description, service: definition.service });
  }
  const existing = registered.filter((client) => client.client_id === clientID || client.resource === resource);
  // Prefer the selected client's description for already registered custom scopes.
  existing.sort((a, b) => Number(b.client_id === clientID) - Number(a.client_id === clientID) || a.client_id.localeCompare(b.client_id));
  for (const client of existing) {
    for (const [name, labels] of Object.entries(client.scopes)) {
      if (!choices.has(name)) choices.set(name, { name, labels, service: client.name });
    }
  }
  return [...choices.values()];
}

export function availableScopeChoices(choices: ScopeChoice[], entries: ScopeEntry[], query: string): ScopeChoice[] {
  const selected = new Set(entries.map(({ name }) => name));
  const search = query.trim().toLowerCase();
  return choices.filter(({ name, labels, service }) =>
    !selected.has(name) && [name, labels.ja, labels.en, service].some((value) => value.toLowerCase().includes(search)));
}

function validLabel(value: unknown): value is string {
  return typeof value === "string" && value.trim() === value && value.length > 0 && [...value].length <= 500 && !/[\r\n\0]/.test(value);
}

export function scopeDocument(draft: ScopeSelection): { scopes: Record<string, Scope>; required: string[] } {
  const names = draft.entries.map(({ name }) => name);
  if (new Set(names).size !== names.length) throw new Error("Duplicate scope");
  const scopes = Object.fromEntries(draft.entries.map(({ name, ja, en }) => [name, { ja, en }]));
  const selected = draft.entries.filter((entry) => entry.required).map(({ name }) => name);
  // Keep the stored order of unchanged required scopes to preserve existing grants.
  const required = [...draft.requiredOrder.filter((name) => selected.includes(name)), ...selected.filter((name) => !draft.requiredOrder.includes(name))];
  for (const [name, labels] of Object.entries(scopes)) {
    if (!/^[A-Za-z0-9._~:/-]{1,128}$/.test(name) || name === "taskly:login" || !validLabel(labels.ja) || !validLabel(labels.en)) throw new Error("Invalid scope or description");
  }
  if (Object.keys(scopes).length > 32 || new Set(required).size !== required.length || required.join(" ").length > 255 ||
      required.some((name) => !Object.hasOwn(scopes, name))) throw new Error("Invalid required scopes");
  return { scopes, required };
}
