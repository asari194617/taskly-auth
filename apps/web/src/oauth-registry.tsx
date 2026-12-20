import "./style.css";
import "@charcoal-ui/react/dist/index.css";
import "./oauth-registry.css";
import { Button, CharcoalProvider, TextField } from "@charcoal-ui/react";
import { createRoot } from "react-dom/client";
import { useEffect, useState, type FormEvent } from "react";
import { request, json } from "./api";
import { AuthHeader } from "./auth-header";
import { AuthFooter } from "./auth-footer";
import { LocaleRoot, tr, useLocale } from "./i18n";
import { BusyLabel, LoadingStatus } from "./loading";

interface Scope { ja: string; en: string }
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
  confidential_clients: string[]; legacy_introspection_client_id: string;
}
interface ClientDraft {
  key: string; client: Client; existing: boolean; redirects: string; scopes: string; required: string;
  confidential: boolean; originallyConfidential: boolean; secret: string;
}
interface BackendDraft { key: string; backend: Backend; existing: boolean; exchanges: string; secret: string }
const path = "/auth/oauth-registry";
const verificationURL = "/mfa?purpose=security&section=oauth-registry";
const pretty = (value: unknown) => JSON.stringify(value, null, 2);
const lines = (value: string) => value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);

function clientDraft(client: Client, confidential: boolean, existing = true): ClientDraft {
  return { key: crypto.randomUUID(), client, existing, redirects: client.redirect_uris.join("\n"),
    scopes: pretty(client.scopes), required: (client.required_scopes ?? []).join("\n"),
    confidential, originallyConfidential: confidential, secret: "" };
}
function backendDraft(backend: Backend, existing = true): BackendDraft {
  return { key: crypto.randomUUID(), backend, existing, exchanges: pretty(backend.exchanges ?? []), secret: "" };
}
function blankClient(introspector: string): ClientDraft {
  return clientDraft({ client_id: "", name: "", resource: "", redirect_uris: [], scopes: {}, required_scopes: null,
    introspection_client_id: introspector }, false, false);
}

function TextArea({ label, value, onChange, code = false, placeholder }: {
  label: string; value: string; onChange: (value: string) => void; code?: boolean; placeholder?: string;
}) {
  return <label className="registry-field">{label}<textarea value={value} onChange={(event) => onChange(event.target.value)}
    rows={code ? 8 : 3} spellCheck={false} className={code ? "registry-code" : undefined} placeholder={placeholder} /></label>;
}

function ClientEditor({ draft, update, introspectors }: { draft: ClientDraft; update: (draft: ClientDraft) => void; introspectors: string[] }) {
  const { client } = draft;
  function field<K extends keyof Client>(key: K, value: Client[K]) { update({ ...draft, client: { ...client, [key]: value } }); }
  return <div className="registry-fields">
    <TextField label="Client ID" showLabel value={client.client_id} onChange={(value) => field("client_id", value)} disabled={draft.existing} required />
    <TextField label={tr("サービス名", "Service name")} showLabel value={client.name} onChange={(value) => field("name", value)} required />
    <TextField label="Resource URI" showLabel value={client.resource} onChange={(value) => field("resource", value)} placeholder="https://example.com/mcp" required />
    <label className="registry-field">{tr("イントロスペクションのクライアント", "Introspection client")}
      <select value={client.introspection_client_id} onChange={(event) => field("introspection_client_id", event.target.value)}>
        {!introspectors.includes(client.introspection_client_id) && <option value={client.introspection_client_id}>{client.introspection_client_id}</option>}
        {introspectors.map((id) => <option key={id} value={id}>{id}</option>)}
      </select>
    </label>
    <TextArea label={tr("コールバック URI（1 行に 1 件）", "Callback URIs (one per line)")} value={draft.redirects} onChange={(redirects) => update({ ...draft, redirects })} />
    <TextArea label={tr("スコープと同意画面の説明（JSON）", "Scopes and consent descriptions (JSON)")} code value={draft.scopes}
      onChange={(scopes) => update({ ...draft, scopes })} placeholder={'{"service:read": {"ja": "閲覧する", "en": "Read"}}'} />
    <TextArea label={tr("必須スコープ（1 行に 1 件）", "Required scopes (one per line)")} value={draft.required} onChange={(required) => update({ ...draft, required })} />
    <label className="registry-field">{tr("クライアント認証方式", "Client authentication")}
      <select value={draft.confidential ? "secret" : "public"} onChange={(event) => update({ ...draft, confidential: event.target.value === "secret", secret: "" })}>
        <option value="public">{tr("公開クライアント（PKCE）", "Public client (PKCE)")}</option>
        <option value="secret">client_secret_basic</option>
      </select>
    </label>
    {draft.confidential && <label className="registry-field">{tr("クライアントシークレット", "Client secret")}
      <input type="password" autoComplete="new-password" minLength={32} maxLength={1024} value={draft.secret} onChange={(event) => update({ ...draft, secret: event.target.value })}
        placeholder={draft.originallyConfidential ? tr("空欄で現在の値を保持", "Leave blank to keep current secret") : tr("32 文字以上", "At least 32 characters")} />
    </label>}
  </div>;
}

function BackendEditor({ draft, update }: { draft: BackendDraft; update: (draft: BackendDraft) => void }) {
  return <div className="registry-fields">
    <TextField label="Client ID" showLabel value={draft.backend.client_id} onChange={(client_id) => update({ ...draft, backend: { ...draft.backend, client_id } })} disabled={draft.existing} required />
    <label className="registry-field">{tr("イントロスペクション用シークレット", "Introspection secret")}
      <input type="password" autoComplete="new-password" minLength={32} maxLength={1024} value={draft.secret} onChange={(event) => update({ ...draft, secret: event.target.value })}
        placeholder={draft.existing ? tr("空欄で現在の値を保持", "Leave blank to keep current secret") : tr("32 文字以上", "At least 32 characters")} />
    </label>
    <TextArea label={tr("トークン交換の委任規則（JSON）", "Token exchange rules (JSON)")} code value={draft.exchanges} onChange={(exchanges) => update({ ...draft, exchanges })} />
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

  function reset(registry: Registry) {
    const nextClients = Object.values(registry.clients).map((client) => clientDraft(client, registry.confidential_clients.includes(client.client_id)));
    setBase(registry); setClients(nextClients); setBackends(Object.values(registry.backends).map((backend) => backendDraft(backend)));
    setSelected(""); setDirty(false); setConfirm(false);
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

  function changed() { setDirty(true); setConfirm(false); setError(""); setMessage(""); }
  function updateClient(value: ClientDraft) { setClients((items) => items.map((item) => item.key === value.key ? value : item)); changed(); }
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
    setError(""); setMessage(""); setVerify(false);
    const allIDs = [...clients.map((draft) => draft.client.client_id), ...backends.map((draft) => draft.backend.client_id)];
    if (allIDs.some((id) => !/^[A-Za-z0-9._~-]{1,128}$/.test(id)) || new Set(allIDs).size !== allIDs.length) {
      setError(tr("クライアント ID が空欄、不正、または重複しています。", "Client IDs must be valid and unique.")); return;
    }
    const clientSecrets: [string, string][] = [], backendSecrets: [string, string][] = [];
    let clientEntries: [string, Client][], backendEntries: [string, Backend][];
    try {
      clientEntries = clients.map((draft) => {
        const id = draft.client.client_id, required = lines(draft.required);
        if (draft.confidential && !draft.originallyConfidential && draft.secret.length < 32) throw new Error();
        if (draft.confidential && draft.secret) clientSecrets.push([id, draft.secret]);
        if (!draft.confidential) clientSecrets.push([id, ""]);
        return [id, { ...draft.client, redirect_uris: lines(draft.redirects), scopes: JSON.parse(draft.scopes) as Record<string, Scope>,
          required_scopes: required.length || draft.client.required_scopes !== null ? required : null }];
      });
      backendEntries = backends.map((draft) => {
        const id = draft.backend.client_id, exchanges = JSON.parse(draft.exchanges) as Exchange[];
        if (!Array.isArray(exchanges) || (!draft.existing && draft.secret.length < 32)) throw new Error();
        if (draft.secret) backendSecrets.push([id, draft.secret]);
        return [id, { ...draft.backend, exchanges: exchanges.length ? exchanges : undefined }];
      });
    } catch { setError(tr("JSON の形式と、新規シークレットの長さを確認してください。", "Check the JSON format and the length of new secrets.")); return; }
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
  return <CharcoalProvider><div className="registry-page">
    <AuthHeader><a href="/profile">{tr("アカウント", "Account")}</a></AuthHeader>
    <main className="registry-main">
      <div className="registry-heading"><div><h1>{tr("OAuth 管理", "OAuth administration")}</h1><p className="account-intro">{tr("外部サービスの認可とトークン検証の登録を管理します。", "Manage authorization and token validation registrations for external services.")}</p></div>
      {base && <span className="registry-revision">Revision {base.revision}</span>}</div>
      {loading && <LoadingStatus>{tr("登録情報を読み込んでいます。", "Loading registrations")}</LoadingStatus>}
      {error && <p className="message error" role="alert">{error}</p>}
      {message && <p className="message" role="status">{message}</p>}
      {verify && <p><a href={verificationURL} target="_blank" rel="noopener noreferrer">{tr("別タブで追加認証を行う", "Verify in another tab")}</a> {tr("認証後、この画面に戻って保存してください。", "Return here and save once verified.")}</p>}
      {base && <form onSubmit={(event) => void save(event)}>
        <fieldset disabled={saving || loading} className="registry-form">
          <div className="registry-workspace">
            <aside className="registry-list">
              <div className="registry-list-title"><h2>{tr("OAuth クライアント", "OAuth clients")}</h2><Button type="button" onClick={addClient}>{tr("追加", "Add")}</Button></div>
              {clients.map((draft) => <button key={draft.key} type="button" className="registry-item" aria-pressed={selected === draft.key} onClick={() => setSelected(draft.key)}><strong>{draft.client.name || tr("新規クライアント", "New client")}</strong><span>{draft.client.client_id || tr("未設定", "Unconfigured")}</span></button>)}
              <div className="registry-list-title"><h2>{tr("バックエンド", "Backends")}</h2><Button type="button" onClick={addBackend}>{tr("追加", "Add")}</Button></div>
              <div className="registry-builtin"><strong>{base.legacy_introspection_client_id}</strong><span>{tr("既存ログイン用（固定）", "Existing login (built-in)")}</span></div>
              {backends.map((draft) => <button key={draft.key} type="button" className="registry-item" aria-pressed={selected === draft.key} onClick={() => setSelected(draft.key)}><strong>{draft.backend.client_id || tr("新規バックエンド", "New backend")}</strong><span>{tr("イントロスペクション", "Introspection")}</span></button>)}
            </aside>
            <section className="registry-editor">
              {activeClient && <><h2>{tr("OAuth クライアントの設定", "OAuth client settings")}</h2><ClientEditor draft={activeClient} update={updateClient} introspectors={[base.legacy_introspection_client_id, ...backends.map((draft) => draft.backend.client_id).filter(Boolean)]} /></>}
              {activeBackend && <><h2>{tr("バックエンドの設定", "Backend settings")}</h2><BackendEditor draft={activeBackend} update={updateBackend} /></>}
              {!activeClient && !activeBackend && <div className="registry-empty"><h2>{tr("登録の詳細", "Registration details")}</h2><p>{tr("左の一覧から登録を選択するか、新しい登録を追加してください。", "Select a registration from the list or add a new one.")}</p></div>}
              {(activeClient || activeBackend) && <Button type="button" onClick={() => remove(selected)}>{tr("この登録を削除", "Remove this registration")}</Button>}
            </section>
          </div>
          <div className="registry-save"><label><input type="checkbox" checked={confirm} disabled={!dirty} onChange={(event) => setConfirm(event.target.checked)}/>{tr("変更対象の発行済みトークン・保留中の認可が失効することを確認しました。", "I understand changed registrations revoke issued tokens and pending authorizations.")}</label>
            <div className="registry-actions"><Button type="button" onClick={() => { if (!dirty || window.confirm(tr("保存していない変更を破棄しますか？", "Discard unsaved changes?"))) void load(); }}>{tr("再読み込み", "Reload")}</Button><Button type="submit" variant="Primary" disabled={!dirty || !confirm || saving}><BusyLabel busy={saving}>{tr("変更を保存", "Save changes")}</BusyLabel></Button></div>
          </div>
        </fieldset>
      </form>}
      {!base && !loading && <Button type="button" onClick={() => void load()}>{tr("再読み込み", "Reload")}</Button>}
    </main><AuthFooter showReturnLink />
  </div></CharcoalProvider>;
}

createRoot(document.getElementById("app")!).render(<LocaleRoot component={RegistryApp} />);
