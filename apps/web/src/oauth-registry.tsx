import "./style.css";
import "@charcoal-ui/react/dist/index.css";
import "./oauth-registry.css";
import { Button, CharcoalProvider, Checkbox, Clickable, DropdownMenuItem, DropdownSelector, Modal, ModalAlign, ModalBody, ModalButtons, ModalHeader, TextArea, TextField } from "@charcoal-ui/react";
import { createRoot } from "react-dom/client";
import { useEffect, useState, type FormEvent } from "react";
import { request, json } from "./api";
import { AuthHeader } from "./auth-header";
import { AuthFooter } from "./auth-footer";
import { LocaleRoot, tr, useLocale } from "./i18n";
import { BusyLabel, LoadingStatus } from "./loading";
import { clientIDError, clientIDHint, parseExchanges, secretError, secretHint } from "./oauth-registry-validation";
import { availableScopeChoices, scopeChoices, scopeDocument, scopeEntry, scopeSelection, type Scope, type ScopeChoice, type ScopeDefinition, type ScopeEntry, type ScopeSelection } from "./oauth-registry-scopes";
interface Client {
  client_id: string; name: string; resource: string; redirect_uris: string[];
  scopes: Record<string, Scope>; required_scopes: string[] | null; introspection_client_id: string;
}
interface Exchange {
  parent_client_id: string; target_resource: string; target_introspection_client_id: string; scopes: Record<string, string[]>;
}
interface Backend { client_id: string; exchanges?: Exchange[] }
interface Registry {
  revision: number; clients: Record<string, Client>; backends: Record<string, Backend>;
  confidential_clients: string[]; legacy_introspection_client_id: string; scope_catalog?: ScopeDefinition[];
}
interface ClientDraft {
  key: string; client: Client; existing: boolean; redirects: string; scopes: ScopeSelection;
  confidential: boolean; originallyConfidential: boolean; secret: string;
}
interface BackendDraft { key: string; backend: Backend; existing: boolean; exchanges: string; secret: string }
const path = "/auth/oauth-registry";
const verificationURL = "/mfa?purpose=security&section=oauth-registry";
const pretty = (value: unknown) => JSON.stringify(value, null, 2);
const lines = (value: string) => value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);

function clientDraft(client: Client, confidential: boolean, existing = true): ClientDraft {
  return { key: crypto.randomUUID(), client, existing, redirects: client.redirect_uris.join("\n"),
    scopes: scopeSelection(client.scopes, client.required_scopes ?? []),
    confidential, originallyConfidential: confidential, secret: "" };
}
function backendDraft(backend: Backend, existing = true): BackendDraft {
  return { key: crypto.randomUUID(), backend, existing, exchanges: pretty(backend.exchanges ?? []), secret: "" };
}
function blankClient(introspector: string): ClientDraft {
  return clientDraft({ client_id: "", name: "", resource: "", redirect_uris: [], scopes: {}, required_scopes: null,
    introspection_client_id: introspector }, false, false);
}

type FieldIssue = { key: string; field: "id" | "secret" | "exchanges"; message: string };

function fieldProps(field: FieldIssue["field"], issue: FieldIssue | null, hint?: string) {
  const invalid = issue?.field === field;
  return { id: `registry-${field}`, invalid, assistiveText: invalid ? issue.message : hint };
}

function RegistryTextArea({ label, value, onChange, code = false, issue = null }: {
  label: string; value: string; onChange: (value: string) => void; code?: boolean; issue?: FieldIssue | null;
}) {
  return <TextArea label={label} showLabel value={value} onChange={onChange} rows={code ? 8 : 3} maxRows={code ? 16 : 8}
    spellCheck={false} className={code ? "registry-code" : undefined} {...(code && fieldProps("exchanges", issue))} />;
}

function ScopeCard({ entry, update, remove }: {
  entry: ScopeEntry; update: (value: ScopeEntry) => void; remove: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState("");
  function field<K extends keyof ScopeEntry>(key: K, value: ScopeEntry[K]) {
    update({ ...entry, [key]: value }); setError("");
  }
  function finishEditing() {
    try {
      scopeDocument({ entries: [entry], requiredOrder: [] });
      setEditing(false); setError("");
    } catch {
      setError(tr("日英の説明を確認してください。", "Check the descriptions in both languages."));
    }
  }
  return <fieldset className="registry-scope-card">
    <legend>{entry.name}</legend>
    {editing ? <>
      <div className="registry-scope-labels">
        <TextField label={tr("同意画面の説明（日本語）", "Consent description (Japanese)")} showLabel value={entry.ja} onChange={(value) => field("ja", value)} required />
        <TextField label={tr("同意画面の説明（英語）", "Consent description (English)")} showLabel value={entry.en} onChange={(value) => field("en", value)} required />
      </div>
    </> : <p className="registry-scope-description">{tr(entry.ja, entry.en)}</p>}
    <div className="registry-scope-card-actions">
      <Checkbox checked={entry.required} onChange={(checked) => field("required", checked)}>{tr("必須スコープ", "Required scope")}</Checkbox>
      <div className="registry-scope-card-buttons">
        <Button type="button" onClick={() => editing ? finishEditing() : setEditing(true)}>{editing ? tr("完了", "Done") : tr("編集", "Edit")}</Button>
        <Button type="button" onClick={remove}>{tr("削除", "Remove")}</Button>
      </div>
    </div>
    {error && <p className="message error" role="alert">{error}</p>}
  </fieldset>;
}

function ScopePicker({ choices, entries, add, close }: {
  choices: ScopeChoice[]; entries: ScopeEntry[]; add: (choices: ScopeChoice[]) => void; close: () => void;
}) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const available = availableScopeChoices(choices, entries, "");
  const matching = availableScopeChoices(choices, entries, query);
  const limit = 32 - entries.length;

  return <Modal title={tr("スコープを追加", "Add scopes")} size="M" scroll="inside" isOpen onClose={close} isDismissable closeButtonAriaLabel={tr("閉じる", "Close")}>
    <ModalHeader />
    <ModalBody>
      <ModalAlign>
        <div className="registry-scope-picker">
          <TextField label={tr("スコープを検索", "Search scopes")} showLabel autoFocus value={query} onChange={setQuery}
            placeholder={tr("スコープ名・説明で検索", "Search by name or description")} spellCheck={false} />
          <div className="registry-scope-options">
            {matching.map((choice) => <Checkbox key={choice.name} checked={selected.includes(choice.name)}
              disabled={!selected.includes(choice.name) && selected.length >= limit}
              onChange={(checked) => setSelected((names) => checked ? [...names, choice.name] : names.filter((name) => name !== choice.name))}>
              <span className="registry-scope-option">
                <strong>{choice.name}</strong>
                <span>{tr(choice.labels.ja, choice.labels.en)}</span>
                <small>{choice.service === "taskly" ? "Taskly" : choice.service === "guidance" ? tr("Taskly 企業ガイダンス", "Taskly Company Guidance") : choice.service}</small>
              </span>
            </Checkbox>)}
            {matching.length === 0 && <p className="registry-scope-note" role="status">{query.trim() ? tr("一致するスコープがありません。", "No matching scopes.") : tr("追加できるスコープがありません。", "No scopes available to add.")}</p>}
          </div>
        </div>
      </ModalAlign>
    </ModalBody>
    <ModalButtons>
      <Button type="button" variant="Primary" fullWidth disabled={selected.length === 0} onClick={() => add(available.filter((choice) => selected.includes(choice.name)))}>
        {tr(`${selected.length} 件を追加`, `Add ${selected.length} scopes`)}
      </Button>
      <Button type="button" fullWidth onClick={close}>{tr("キャンセル", "Cancel")}</Button>
    </ModalButtons>
  </Modal>;
}

function ScopeEditor({ draft, choices, update }: {
  draft: ScopeSelection; choices: ScopeChoice[]; update: (value: ScopeSelection) => void;
}) {
  const [pickerOpen, setPickerOpen] = useState(false);
  const { entries } = draft;
  function changeEntries(entries: ScopeEntry[]) { update({ ...draft, entries }); }
  const available = availableScopeChoices(choices, entries, "");

  return <div className="registry-scopes">
    <div className="registry-scope-heading">
      <h3>{tr("スコープ", "Scopes")}</h3>
      <Button type="button" disabled={available.length === 0 || entries.length >= 32} onClick={() => setPickerOpen(true)}>{tr("スコープを追加", "Add scopes")}</Button>
    </div>
    <p className="registry-scope-note">{tr("このクライアントに許可するスコープを選び、必ず要求するものにチェックを入れます。", "Select the scopes this client may request, and mark any that are required.")}</p>
    <div className="registry-scope-list" aria-label={tr("許可するスコープ", "Allowed scopes")}>
      {entries.map((entry) => <ScopeCard key={entry.key} entry={entry}
        update={(value) => changeEntries(entries.map((item) => item.key === value.key ? value : item))}
        remove={() => changeEntries(entries.filter((item) => item.key !== entry.key))} />)}
      {entries.length === 0 && <p className="registry-scope-note">{tr("スコープが選択されていません。", "No scopes selected.")}</p>}
    </div>
    {pickerOpen && <ScopePicker choices={choices} entries={entries} close={() => setPickerOpen(false)} add={(selected) => {
      changeEntries([...entries, ...selected.map((choice) => scopeEntry(choice.name, choice.labels))]);
      setPickerOpen(false);
    }} />}
  </div>;
}

function ClientEditor({ draft, update, introspectors, scopeChoices, issue }: {
  issue: FieldIssue | null;
  draft: ClientDraft; update: (draft: ClientDraft) => void; introspectors: string[]; scopeChoices: ScopeChoice[];
}) {
  const { client } = draft;
  const introspectionChoices = introspectors.includes(client.introspection_client_id) ? introspectors : [client.introspection_client_id, ...introspectors];
  function field<K extends keyof Client>(key: K, value: Client[K]) { update({ ...draft, client: { ...client, [key]: value } }); }
  return <div className="registry-fields">
    <TextField label="Client ID" showLabel value={client.client_id} onChange={(value) => field("client_id", value)} disabled={draft.existing} required aria-required="true"
      {...fieldProps("id", issue, draft.existing ? undefined : clientIDHint())} />
    <TextField label={tr("サービス名", "Service name")} showLabel value={client.name} onChange={(value) => field("name", value)} required />
    <TextField label="Resource URI" showLabel value={client.resource} onChange={(value) => field("resource", value)} placeholder="https://example.com/mcp" required />
    <DropdownSelector label={tr("イントロスペクションのクライアント", "Introspection client")} showLabel
      value={client.introspection_client_id} onChange={(value) => field("introspection_client_id", value)}>
      {Array.from(new Set(introspectionChoices)).map((id) => <DropdownMenuItem key={id} value={id}>{id}</DropdownMenuItem>)}
    </DropdownSelector>
    <RegistryTextArea label={tr("コールバック URI（1 行に 1 件）", "Callback URIs (one per line)")} value={draft.redirects} onChange={(redirects) => update({ ...draft, redirects })} />
    <ScopeEditor key={draft.key} draft={draft.scopes} choices={scopeChoices} update={(scopes) => update({ ...draft, scopes })} />
    <DropdownSelector label={tr("クライアント認証方式", "Client authentication")} showLabel
      value={draft.confidential ? "secret" : "public"} onChange={(value) => update({ ...draft, confidential: value === "secret", secret: "" })}>
      <DropdownMenuItem value="public">{tr("公開クライアント（PKCE）", "Public client (PKCE)")}</DropdownMenuItem>
      <DropdownMenuItem value="secret">client_secret_basic</DropdownMenuItem>
    </DropdownSelector>
    {draft.confidential && <TextField label={tr("クライアントシークレット", "Client secret")} showLabel
      type="password" autoComplete="new-password" aria-required={!draft.originallyConfidential} value={draft.secret} onChange={(secret) => update({ ...draft, secret })}
      {...fieldProps("secret", issue, secretHint(draft.originallyConfidential))} />}
  </div>;
}

function BackendEditor({ draft, update, issue }: { draft: BackendDraft; update: (draft: BackendDraft) => void; issue: FieldIssue | null }) {
  return <div className="registry-fields">
    <TextField label="Client ID" showLabel value={draft.backend.client_id} onChange={(client_id) => update({ ...draft, backend: { ...draft.backend, client_id } })} disabled={draft.existing} required aria-required="true"
      {...fieldProps("id", issue, draft.existing ? undefined : clientIDHint())} />
    <TextField label={tr("イントロスペクション用シークレット", "Introspection secret")} showLabel
      type="password" autoComplete="new-password" aria-required={!draft.existing} value={draft.secret} onChange={(secret) => update({ ...draft, secret })}
      {...fieldProps("secret", issue, secretHint(draft.existing))} />
    <RegistryTextArea label={tr("トークン交換の委任規則（JSON）", "Token exchange rules (JSON)")} code issue={issue} value={draft.exchanges} onChange={(exchanges) => update({ ...draft, exchanges })} />
    <p className="account-intro">{tr("親クライアント・交換先 resource・イントロスペクション主体・必要スコープを指定します。", "Specify the parent client, target resource, introspection client and required scopes.")}</p>
  </div>;
}

function RegistryApp() {
  const locale = useLocale();
  const [base, setBase] = useState<Registry | null>(null);
  const [clients, setClients] = useState<ClientDraft[]>([]);
  const [backends, setBackends] = useState<BackendDraft[]>([]);
  const [selected, setSelected] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [verify, setVerify] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [issue, setIssue] = useState<FieldIssue | null>(null);
  useEffect(() => {
    // The invalid field may belong to a different editor. Focus after it mounts.
    if (issue) document.getElementById(`registry-${issue.field}`)?.focus();
  }, [issue]);

  function reportIssue(draft: ClientDraft | BackendDraft, field: FieldIssue["field"], message: string) {
    const registration = "client" in draft
      ? tr(`OAuth クライアント（${clients.indexOf(draft) + 1}件目）`, `OAuth client #${clients.indexOf(draft) + 1}`)
      : tr(`バックエンド（${backends.indexOf(draft) + 1}件目）`, `Backend #${backends.indexOf(draft) + 1}`);
    setSelected(draft.key);
    setIssue({ key: draft.key, field, message });
    setError(`${registration}: ${message}`);
  }

  function reset(registry: Registry) {
    const nextClients = Object.values(registry.clients).map((client) => clientDraft(client, registry.confidential_clients.includes(client.client_id)));
    setBase(registry); setClients(nextClients); setBackends(Object.values(registry.backends).map((backend) => backendDraft(backend)));
    setSelected(""); setDirty(false); setConfirm(false); setIssue(null);
  }

  async function load() {
    setLoading(true); setError(""); setMessage(""); setVerify(false);
    try {
      const response = await request(path);
      if (response.status === 401) { location.assign("/login?next=oauth-registry"); return; }
      if (response.status === 403) { setBase(null); setError(tr("OAuth 管理者権限が必要です。", "OAuth administrator access is required.")); return; }
      if (!response.ok) throw new Error();
      reset(await json<Registry>(response));
    } catch { setError(tr("登録情報を読み込めませんでした。", "Could not load registrations.")); }
    finally { setLoading(false); }
  }

  useEffect(() => { void load(); }, []);
  useEffect(() => { document.title = `${tr("OAuth 管理", "OAuth administration")} | Taskly`; }, [locale]);
  useEffect(() => {
    if (!dirty) return;
    const prevent = (event: BeforeUnloadEvent) => { event.preventDefault(); };
    window.addEventListener("beforeunload", prevent);
    return () => window.removeEventListener("beforeunload", prevent);
  }, [dirty]);

  function changed() { setDirty(true); setConfirm(false); setError(""); setMessage(""); setIssue(null); }
  function updateClient(value: ClientDraft) {
    setClients((items) => items.map((item) => item.key === value.key ? value : item));
    changed();
  }
  function updateBackend(value: BackendDraft) { setBackends((items) => items.map((item) => item.key === value.key ? value : item)); changed(); }
  function addClient() {
    if (!base) return;
    const draft = blankClient(base.legacy_introspection_client_id);
    setClients([...clients, draft]); setSelected(draft.key); changed();
  }
  function addBackend() {
    const draft = backendDraft({ client_id: "" }, false);
    setBackends([...backends, draft]); setSelected(draft.key); changed();
  }
  function remove(key: string) { setClients(clients.filter((item) => item.key !== key)); setBackends(backends.filter((item) => item.key !== key)); setSelected(""); changed(); }

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!base || !dirty || saving || !confirm) return;
    setError(""); setMessage(""); setVerify(false); setIssue(null);
    // Check immutable IDs first so duplicates point to the editable registration.
    const usedIDs = new Set<string>();
    for (const draft of [...clients, ...backends].sort((a, b) => Number(b.existing) - Number(a.existing))) {
      const id = "client" in draft ? draft.client.client_id : draft.backend.client_id;
      const problem = clientIDError(id, usedIDs);
      if (problem) return reportIssue(draft, "id", problem);
      usedIDs.add(id);
    }
    const clientSecrets: [string, string][] = [], backendSecrets: [string, string][] = [];
    const clientEntries: [string, Client][] = [], backendEntries: [string, Backend][] = [];
    for (const draft of clients) {
      const id = draft.client.client_id;
      let settings: ReturnType<typeof scopeDocument>;
      try {
        settings = scopeDocument(draft.scopes);
        if (!Object.keys(settings.scopes).length) throw new Error();
      } catch {
        setSelected(draft.key);
        setError(`${draft.client.name || id}: ${tr("スコープ名、説明、必須スコープを確認してください。", "Check scope names, descriptions and required scopes.")}`);
        return;
      }
      const { scopes, required } = settings;
      if (draft.confidential) {
        const problem = secretError(draft.secret, draft.originallyConfidential);
        if (problem) return reportIssue(draft, "secret", problem);
        if (draft.secret) clientSecrets.push([id, draft.secret]);
      } else clientSecrets.push([id, ""]);
      clientEntries.push([id, { ...draft.client, redirect_uris: lines(draft.redirects), scopes,
        required_scopes: required.length || draft.client.required_scopes !== null ? required : null }]);
    }
    for (const draft of backends) {
      const id = draft.backend.client_id;
      const result = parseExchanges(draft.exchanges);
      if (result.error !== undefined) return reportIssue(draft, "exchanges", result.error);
      const problem = secretError(draft.secret, draft.existing);
      if (problem) return reportIssue(draft, "secret", problem);
      const exchanges = result.exchanges as Exchange[];
      if (draft.secret) backendSecrets.push([id, draft.secret]);
      backendEntries.push([id, { ...draft.backend, exchanges: exchanges.length ? exchanges : undefined }]);
    }
    setSaving(true);
    try {
      const response = await request(path, { revision: base.revision, clients: Object.fromEntries(clientEntries), backends: Object.fromEntries(backendEntries),
        client_secrets: Object.fromEntries(clientSecrets), backend_secrets: Object.fromEntries(backendSecrets) });
      if (response.status === 401) { setError(tr("セッションが終了しました。別タブでログインしてください。", "Your session expired. Sign in in another tab.")); setVerify(true); return; }
      if (!response.ok) {
        const payload = await json<{ error?: string; detail?: string }>(response);
        if (payload.error === "step_up_required") { setVerify(true); setError(tr("保存するには追加認証が必要です。", "Additional verification is required to save.")); return; }
        if (payload.error === "revision_conflict") { setError(tr("他の管理者が登録を更新しました。変更を確認してから再読み込みしてください。", "Another administrator updated the registry. Review your changes before reloading.")); return; }
        if (payload.error === "invalid_registry") { setError(`${tr("登録内容が無効です。", "Invalid registration.")} ${payload.detail ?? ""}`); return; }
        throw new Error();
      }
      reset(await json<Registry>(response)); setMessage(tr("登録を更新しました。", "Registrations updated."));
    } catch { setError(tr("登録を保存できませんでした。", "Could not save registrations.")); }
    finally { setSaving(false); }
  }

  const activeClient = clients.find((draft) => draft.key === selected);
  const activeBackend = backends.find((draft) => draft.key === selected);
  const activeIssue = issue?.key === selected ? issue : null;
  return <CharcoalProvider><div className="registry-page">
    <AuthHeader><a href="/profile">{tr("アカウント", "Account")}</a></AuthHeader>
    <main className="registry-main">
      <div className="registry-heading"><div><h1>{tr("OAuth 管理", "OAuth administration")}</h1><p className="account-intro">{tr("外部サービスの認可とトークン検証の登録を管理します。", "Manage authorization and token validation registrations for external services.")}</p></div>
      {base && <span className="registry-revision" title={tr("複数の管理者による同時編集時の上書きを防ぐための番号です。", "Prevents overwrites when multiple administrators edit at the same time.")}>{tr("設定バージョン", "Settings version")} {base.revision}</span>}</div>
      {loading && <LoadingStatus>{tr("登録情報を読み込んでいます。", "Loading registrations")}</LoadingStatus>}
      {error && <p className="message error" role="alert">{error}</p>}
      {message && <p className="message" role="status">{message}</p>}
      {verify && <p><a href={verificationURL} target="_blank" rel="noopener noreferrer">{tr("別タブで追加認証を行う", "Verify in another tab")}</a> {tr("認証後、この画面に戻って保存してください。", "Return here and save once verified.")}</p>}
      {base && <form onSubmit={(event) => void save(event)}>
        <fieldset disabled={saving || loading} className="registry-form">
          <div className="registry-workspace">
            <aside className="registry-list">
              <div className="registry-list-title"><h2>{tr("OAuth クライアント", "OAuth clients")}</h2><Button type="button" onClick={addClient}>{tr("追加", "Add")}</Button></div>
              {clients.map((draft) => <Clickable key={draft.key} type="button" className="registry-item" aria-pressed={selected === draft.key} onClick={() => setSelected(draft.key)}><strong>{draft.client.name || tr("新規クライアント", "New client")}</strong><span>{draft.client.client_id || tr("未設定", "Unconfigured")}</span></Clickable>)}
              <div className="registry-list-title"><h2>{tr("バックエンド", "Backends")}</h2><Button type="button" onClick={addBackend}>{tr("追加", "Add")}</Button></div>
              <div className="registry-builtin"><strong>{base.legacy_introspection_client_id}</strong><span>{tr("既存ログイン用（固定）", "Existing login (built-in)")}</span></div>
              {backends.map((draft) => <Clickable key={draft.key} type="button" className="registry-item" aria-pressed={selected === draft.key} onClick={() => setSelected(draft.key)}><strong>{draft.backend.client_id || tr("新規バックエンド", "New backend")}</strong><span>{tr("イントロスペクション", "Introspection")}</span></Clickable>)}
            </aside>
            <section className="registry-editor">
              {activeClient && <><h2>{tr("OAuth クライアントの設定", "OAuth client settings")}</h2><ClientEditor draft={activeClient} update={updateClient} issue={activeIssue} introspectors={[base.legacy_introspection_client_id, ...backends.map((draft) => draft.backend.client_id).filter(Boolean)]} scopeChoices={scopeChoices(base.scope_catalog ?? [], Object.values(base.clients), activeClient.client.resource, activeClient.client.client_id)} /></>}
              {activeBackend && <><h2>{tr("バックエンドの設定", "Backend settings")}</h2><BackendEditor draft={activeBackend} update={updateBackend} issue={activeIssue} /></>}
              {!activeClient && !activeBackend && <div className="registry-empty"><h2>{tr("登録の詳細", "Registration details")}</h2><p>{tr("左の一覧から登録を選択するか、新しい登録を追加してください。", "Select a registration from the list or add a new one.")}</p></div>}
              {(activeClient || activeBackend) && <Button type="button" onClick={() => remove(selected)}>{tr("この登録を削除", "Remove this registration")}</Button>}
            </section>
          </div>
          <div className="registry-save"><Checkbox checked={confirm} disabled={!dirty} onChange={setConfirm}>{tr("変更対象の発行済みトークン・保留中の認可が失効することを確認しました。", "I understand changed registrations revoke issued tokens and pending authorizations.")}</Checkbox>
            <div className="registry-actions"><Button type="button" onClick={() => { if (!dirty || window.confirm(tr("保存していない変更を破棄しますか？", "Discard unsaved changes?"))) void load(); }}>{tr("再読み込み", "Reload")}</Button><Button type="submit" variant="Primary" disabled={!dirty || !confirm || saving}><BusyLabel busy={saving}>{tr("変更を保存", "Save changes")}</BusyLabel></Button></div>
          </div>
        </fieldset>
      </form>}
      {!base && !loading && <Button type="button" onClick={() => void load()}>{tr("再読み込み", "Reload")}</Button>}
    </main><AuthFooter showReturnLink />
  </div></CharcoalProvider>;
}

createRoot(document.getElementById("app")!).render(<LocaleRoot component={RegistryApp} />);
