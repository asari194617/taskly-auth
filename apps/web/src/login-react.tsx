import "./style.css";
import "@charcoal-ui/react/dist/index.css";
import { Button, CharcoalProvider, DropdownMenuItem, DropdownSelector, TextField } from "@charcoal-ui/react";
import { createRoot } from "react-dom/client";
import { useEffect, useState, type FormEvent } from "react";
import { AuthHeader } from "./auth-header";
import { AuthFooter } from "./auth-footer";
import { request, json } from "./api";
import { apiBase } from "./config";
import { decodeBase64url, encodeBase64url } from "./dom";
import { LocaleRoot, tr, useLocale } from "./i18n";
import { BusyLabel, LoadingStatus } from "./loading";
import { finishFlow, isCurrentOAuthRequest, isLoginMethodStep, loginPageContext, normalizeLoginEmail, parseLoginMethods, parseLoginMfaMethods, saveFlow, schoolEmailLocalPart, schoolEmailSuffix, securityDetailSection, securityDetailURL, securityLoginURL, type LoginFactorMethod, type LoginFlow, type LoginMethod, type LoginMethodStep, type MailCodeDelivery, type SecurityDetailSection } from "./login-flow";
import type { StepUpMethod, StepUpStatus } from "./security-step-up";
import { isIOSGoogleApp, passkeySupport, type PasskeySupport } from "./passkey-support";
import { PasskeyBrowserHelp } from "./passkey-browser-help";
import { reportAuthError } from "./telemetry";

type Step = "email" | LoginMethodStep | "mfa";
interface LoginPayload { mfa_required?: boolean; auth_challenge?: string; methods?: unknown; error?: string }
interface PasskeyBeginPayload { request_id: string; options: { publicKey: PublicKeyCredentialRequestOptionsJSON } }
type MfaMethod = LoginFactorMethod | "email";

function mfaMethodLabel(method: MfaMethod): string {
  return method === "totp" ? tr("認証アプリ", "Authenticator app")
    : method === "recovery" ? tr("復旧コード", "Recovery code") : tr("メールコード", "Email code");
}

function MfaMethodSelector({ method, methods, onChange }: { method: MfaMethod; methods: MfaMethod[]; onChange: (value: MfaMethod) => void }) {
  if (methods.length < 2) return null;
  return <DropdownSelector className="mfa-method-selector" label={tr("認証方法", "Authentication method")} showLabel name="method" value={method} assistiveText={tr(`選択中: ${mfaMethodLabel(method)}`, `Selected: ${mfaMethodLabel(method)}`)} onChange={(value) => {
    if (methods.includes(value as MfaMethod)) onChange(value as MfaMethod);
  }}>{methods.map((option) => <DropdownMenuItem key={option} value={option}>{mfaMethodLabel(option)}</DropdownMenuItem>)}</DropdownSelector>;
}

function MfaCodeField({ method, value, onChange }: { method: MfaMethod; value: string; onChange: (value: string) => void }) {
  const label = method === "totp" ? tr("認証アプリの6桁コード", "Six-digit authenticator code")
    : method === "recovery" ? tr("復旧コード", "Recovery code") : tr("メールコード", "Email code");
  const recovery = method === "recovery";
  const hint = tr("半角数字6桁で入力してください。", "Enter six digits (0–9).");
  return <TextField id="factor" label={label} showLabel required aria-required="true" autoFocus
    inputMode={recovery ? "text" : "numeric"} autoComplete={recovery ? "off" : "one-time-code"}
    pattern={recovery ? undefined : "[0-9]{6}"} assistiveText={recovery ? undefined : hint}
    onInvalid={(event) => { if (event.currentTarget.validity.patternMismatch) event.currentTarget.setCustomValidity(hint); }}
    onInput={(event) => event.currentTarget.setCustomValidity("")}
    value={value} onChange={onChange} />;
}

function MfaFeedback({ error, notice }: { error: string; notice: string }) {
  return <>{error && <p id="error" className="message error" role="alert">{error}</p>}{notice && <p className="message" role="status">{notice}</p>}</>;
}

const step = document.body.dataset.step as Step;
const securityMode = step === "mfa" && new URLSearchParams(location.search).get("purpose") === "security";
const { flow, requestID: recoveryRequestID } = securityMode ? { flow: null, requestID: "" }
  : loginPageContext(step === "email", location.search, history.state?.oauthRequestID, sessionStorage);
if (recoveryRequestID && history.state?.oauthRequestID !== recoveryRequestID) {
  history.replaceState({ ...history.state, oauthRequestID: recoveryRequestID }, "");
}

const mfaMethods = parseLoginMfaMethods(flow?.mfaMethods) ?? [];
const defaultMfaMethod = mfaMethods.find((method) => method !== "recovery") ?? mfaMethods[0] ?? null;
const loginMethods = parseLoginMethods(flow?.loginMethods) ?? [];
const onlyLoginMethod = loginMethods.length === 1 ? loginMethods[0] ?? null : null;
const initialLoginMethod = flow?.mailCodeDelivery && loginMethods.includes("code") ? "code" : onlyLoginMethod;

async function requestMailCode(email: string): Promise<MailCodeDelivery> {
  try {
    const response = await request("/auth/request-code", { email });
    if (!response.ok) throw response;
    return "requested";
  } catch (cause) {
    reportAuthError("email-code.send", cause, cause instanceof Response ? { status: cause.status, endpoint: "/auth/request-code" } : {});
    return "failed";
  }
}

function LoginRestart({ title, requestID }: { title: string; requestID: string }) {
  const [canRestart, setCanRestart] = useState(false);
  const query = new URLSearchParams({ request_id: requestID }).toString();

  useEffect(() => {
    if (!requestID) return;
    let disposed = false;
    void request(`/auth/login/restart?${query}`).then(
      (response) => { if (!disposed) setCanRestart(response.status === 204); },
      () => { if (!disposed) setCanRestart(false); },
    );
    return () => { disposed = true; };
  }, [requestID, query]);

  return <CharcoalProvider><main>
    <AuthHeader />
    <h1 id="login-restart-title" tabIndex={-1}>{title}</h1>
    {canRestart ? <div className="login-restart-actions">
      <a href={`${apiBase}/oauth/restart?${query}`} referrerPolicy="no-referrer">{tr("元のサービスでログインをやり直す", "Restart sign-in from the original service")}</a>
    </div> : <p role="status">{tr("元のサービスに戻って、ログインを最初からやり直してください。", "Go back to the service you were using and start signing in again.")}</p>}
    <AuthFooter />
  </main></CharcoalProvider>;
}

function LoginApp() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [factor, setFactor] = useState("");
  const [method, setMethod] = useState<LoginMethod | null>(step === "mfa" ? defaultMfaMethod : step === "mail-code" ? initialLoginMethod : null);
  const factorMethod = method === "passkey" ? null : method;
  const showMethodOptions = step === "mail-code" && method === null && loginMethods.length > 0;
  const showPasskeyButton = loginMethods.includes("passkey") && (step === "password" || showMethodOptions || method === "passkey");
  const [error, setError] = useState("");
  const [delivery, setDelivery] = useState(flow?.mailCodeDelivery);
  const [busyAction, setBusyAction] = useState<"submit" | "send-code" | "passkey" | null>(null);
  const busy = busyAction !== null;
  const sendingCode = busyAction === "send-code";
  const submitBusy = busyAction === "submit" || (sendingCode && (step === "email" || step === "password"));
  const sendingLabel = tr("メールコードを送信中…", "Sending email code…");
  const [restart, setRestart] = useState(false);
  const [interrupted, setInterrupted] = useState(false);
  const [passkeyAvailability, setPasskeyAvailability] = useState<PasskeySupport | "checking">("checking");
  const [passkeyBrowserHelp, setPasskeyBrowserHelp] = useState(false);
  const showPasskeyBrowserHelp = passkeyAvailability === "ios-google-app" || passkeyBrowserHelp;
  const invalid = interrupted || !flow || (step !== "email" && !flow.email) || (step === "mfa" && !flow.challenge);

  function canContinue() {
    if (flow && isCurrentOAuthRequest(flow.requestID, sessionStorage)) return true;
    setInterrupted(true);
    return false;
  }

  useEffect(() => {
    const requestID = flow?.requestID;
    if (!requestID) return;
    // A page restored from browser history can still have the old flow in memory.
    const checkRestoredFlow = () => {
      if (!isCurrentOAuthRequest(requestID, sessionStorage)) setInterrupted(true);
    };
    window.addEventListener("pageshow", checkRestoredFlow);
    return () => window.removeEventListener("pageshow", checkRestoredFlow);
  }, []);

  useEffect(() => {
    if (!isLoginMethodStep(step) || !loginMethods.includes("passkey")) return;
    void passkeySupport(navigator.userAgent, !!navigator.credentials?.get, window.PublicKeyCredential).then((availability) => {
      setPasskeyAvailability(availability);
      if (availability !== "available") reportAuthError("passkey.support", { name: "Unavailable" });
    });
  }, []);

  function afterLogin(current: LoginFlow) {
    const target = current.next === "security" ? securityDetailURL(current.nextSection || null)
      : current.next ? `/${current.next}` : `${apiBase}/oauth/authorize?request_id=${encodeURIComponent(current.requestID)}&restart=1`;
    finishFlow(current, sessionStorage);
    location.assign(target);
  }

  function selectMethod(next: LoginMethod | null) {
    if (!canContinue()) return;
    setMethod(next);
    setFactor("");
    setError("");
    if (next === null && flow) {
      flow.mailCodeDelivery = undefined;
      setDelivery(undefined);
      saveFlow(flow, sessionStorage);
    }
  }

  async function signIn(fields: { password?: string; code?: string; totp?: string; recovery_code?: string }) {
    if (!flow) return;
    const challenge = step === "mfa" ? flow.challenge : "";
    const response = await request("/auth/login", {
      email: flow.email, password: fields.password ?? "", code: fields.code ?? "",
      totp: fields.totp ?? "", recovery_code: fields.recovery_code ?? "", auth_challenge: challenge,
    });
    const payload = await json<LoginPayload>(response).catch((): LoginPayload => ({}));
    if (response.status === 202 && payload.mfa_required && payload.auth_challenge) {
      const methods = parseLoginMfaMethods(payload.methods);
      if (!methods) throw new Error("Unexpected login MFA methods");
      flow.challenge = payload.auth_challenge;
      flow.mfaMethods = methods;
      flow.mailCodeDelivery = undefined;
      if (methods.find((method) => method !== "recovery") === "code") {
        setBusyAction("send-code");
        flow.mailCodeDelivery = await requestMailCode(flow.email);
      }
      saveFlow(flow, sessionStorage);
      location.assign("/mfa");
      return;
    }
    if (!response.ok || response.status === 202) {
      const restartRequired = challenge && (payload.error === "login_restart_required" ||
        (response.status === 401 && payload.error !== "invalid_factor"));
      if (restartRequired) {
        flow.challenge = "";
        flow.mfaMethods = undefined;
        flow.mailCodeDelivery = undefined;
        saveFlow(flow, sessionStorage);
        setRestart(true);
      }
      if (response.status === 429) {
        setError(tr("試行回数の上限に達しました。時間をおいてからお試しください。", "Too many attempts. Wait a while and try again."));
      } else if (response.status >= 500) {
        setError(tr("現在ログインできません。しばらくしてからお試しください。", "Sign-in is temporarily unavailable. Try again later."));
      } else if (restartRequired) {
        setError(tr("認証の有効期限が切れたか、試行回数の上限に達しました。パスワードからやり直してください。", "Verification expired or reached its attempt limit. Start again with your password."));
      } else if (challenge) {
        setError(tr("コードを確認できませんでした。入力内容を確認して、もう一度お試しください。", "Could not verify the code. Check it and try again."));
      } else if (step === "mail-code" && method === "code") {
        setError(tr("メールコードでログインできませんでした。送信から10分以内の最新のコードをお試しください。", "Could not sign in with an email code. Try the latest code within 10 minutes of requesting it."));
      } else setError(tr("認証できませんでした。入力内容を確認してください。", "Authentication failed. Check your details and try again."));
      return;
    }
    afterLogin(flow);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!flow || busy || !canContinue()) return;
    setError(""); setBusyAction("submit");
    try {
      if (step === "email") {
        const submittedEmail = new FormData(event.currentTarget).get("email");
        const normalizedEmail = normalizeLoginEmail(typeof submittedEmail === "string" ? submittedEmail : email);
        if (!normalizedEmail) {
          setError(tr("学校のメールアドレスを確認してください。", "Check your school email address."));
          return;
        }
        const response = await request("/auth/login/step", { email: normalizedEmail });
        let methodStep: LoginMethodStep | undefined;
        let methods: LoginMethod[] | undefined;
        // The UI and API deploy independently. Keep the previous flow while an older API is serving.
        if (response.status !== 404) {
          if (response.status === 429) {
            setError(tr("試行回数の上限に達しました。時間をおいてからお試しください。", "Too many attempts. Wait a while and try again."));
            return;
          }
          if (!response.ok) throw response;
          const payload = await json<{ step?: unknown; methods?: unknown }>(response);
          if (!isLoginMethodStep(payload?.step)) throw new Error("Unexpected login step");
          methodStep = payload.step;
          if (payload.methods !== undefined) {
            const parsedMethods = parseLoginMethods(payload.methods);
            if (!parsedMethods) throw new Error("Unexpected login methods");
            methods = parsedMethods;
          }
        }
        flow.email = normalizedEmail;
        flow.challenge = "";
        flow.mfaMethods = undefined;
        flow.methodStep = methodStep;
        flow.loginMethods = methods;
        flow.mailCodeDelivery = undefined;
        if (methodStep === "mail-code" && methods?.length === 1 && methods[0] === "code") {
          setBusyAction("send-code");
          flow.mailCodeDelivery = await requestMailCode(normalizedEmail);
        }
        saveFlow(flow, sessionStorage);
        location.assign(`/${methodStep ?? "password"}`);
      } else if (step === "password") await signIn({ password });
      else if (factorMethod) await signIn({ [factorMethod === "recovery" ? "recovery_code" : factorMethod]: factor });
    } catch (cause) { reportAuthError("login.submit", cause); setError(tr("通信に失敗しました。", "The request failed. Please try again.")); }
    finally { setBusyAction(null); }
  }

  async function sendCode(select = false) {
    if (!flow || busy || !canContinue()) return;
    setError("");
    setBusyAction("send-code");
    try {
      const result = await requestMailCode(flow.email);
      if (select) selectMethod("code");
      flow.mailCodeDelivery = result;
      saveFlow(flow, sessionStorage);
      setDelivery(result);
    } finally {
      setBusyAction(null);
    }
  }

  async function passkeyLogin() {
    if (!flow || busy || passkeyAvailability !== "available" || !canContinue()) return;
    setError("");
    if (!navigator.credentials?.get) { setError(tr("このブラウザはパスキーに対応していません。", "This browser does not support passkeys.")); return; }
    setBusyAction("passkey");
    let stage: "passkey.begin" | "passkey.credential" | "passkey.finish" = "passkey.begin";
    try {
      const beginResponse = await request("/auth/passkey/begin", { email: flow.email });
      if (!beginResponse.ok) throw beginResponse;
      const begin = await json<PasskeyBeginPayload>(beginResponse);
      const source = begin.options.publicKey;
      const publicKey = {
        ...source, challenge: decodeBase64url(source.challenge),
        allowCredentials: source.allowCredentials?.map((item) => ({
          id: decodeBase64url(item.id), type: "public-key",
          transports: item.transports as AuthenticatorTransport[] | undefined,
        })),
      } as unknown as PublicKeyCredentialRequestOptions;
      let credential: PublicKeyCredential | null;
      stage = "passkey.credential";
      try {
        credential = await navigator.credentials.get({ publicKey }) as PublicKeyCredential | null;
      } catch (cause) {
        // Some embedded browsers report availability but reject the ceremony.
        if (isIOSGoogleApp(navigator.userAgent)) setPasskeyBrowserHelp(true);
        throw cause;
      }
      if (!credential) throw new Error("no credential");
      const assertion = credential.response as AuthenticatorAssertionResponse;
      stage = "passkey.finish";
      const finishResponse = await request("/auth/passkey/finish", {
        request_id: begin.request_id,
        credential: {
          id: credential.id, rawId: encodeBase64url(credential.rawId), type: credential.type,
          response: {
            clientDataJSON: encodeBase64url(assertion.clientDataJSON),
            authenticatorData: encodeBase64url(assertion.authenticatorData),
            signature: encodeBase64url(assertion.signature),
            userHandle: assertion.userHandle ? encodeBase64url(assertion.userHandle) : null,
          },
          clientExtensionResults: credential.getClientExtensionResults(),
        },
      });
      if (!finishResponse.ok) throw finishResponse;
      afterLogin(flow);
    } catch (cause) {
      reportAuthError(stage, cause, cause instanceof Response ? { status: cause.status, endpoint: stage === "passkey.begin" ? "/auth/passkey/begin" : "/auth/passkey/finish" } : {});
      setError(tr("パスキーで認証できませんでした。もう一度試すか、設定済みの別の方法をお使いください。", "Could not sign in with your passkey. Try again or use another method you have set up."));
    }
    finally { setBusyAction(null); }
  }

  const title = invalid ? tr("ログインを完了できませんでした", "Could not complete sign-in") : {
    email: tr("メールアドレスを入力", "Enter your email address"),
    password: tr("パスワードを入力", "Enter your password"),
    "mail-code": method === "passkey" ? tr("パスキー", "Passkey") : method ? mfaMethodLabel(method) : tr("ログイン方法を選択", "Choose how to sign in"),
    mfa: tr("2段階認証", "Two-factor authentication"),
  }[step];
  const displayedError = error || (method === "code" && delivery === "failed" && !sendingCode ? tr("コードを送信できませんでした。", "Could not send the code.") : "");
  const notice = !displayedError && method === "code" && delivery === "requested" && !sendingCode
    ? tr("送信をリクエストしました。メールに届いた最新のコードを入力してください。", "Code requested. Enter the latest code from your email.") : "";
  useEffect(() => { document.title = `${title} | ${tr("Taskly 認証", "Taskly Authentication")}`; }, [title]);
  useEffect(() => {
    if (invalid) document.getElementById("login-restart-title")?.focus();
  }, [invalid]);
  if (invalid) return <LoginRestart title={title} requestID={recoveryRequestID} />;
  return <CharcoalProvider><main>
    <AuthHeader />
    <h1>{title}</h1>
    {step === "email" && <p>{tr("学校のメールアドレスで続行します。", "Continue with your school email address.")}</p>}
    {step !== "email" && <><p id="email-display" className="account-email">{flow?.email}</p><a className="back-link" href="/login">{tr("メールアドレスを変更", "Change email address")}</a></>}
    {step === "mail-code" && loginMethods.length === 0 && <p className="message error" role="alert">{tr("利用できるログイン方法がありません。", "No sign-in methods are available.")}</p>}
    <MfaFeedback error={displayedError} notice={notice} />
    {restart && <a id="restart" href="/password">{tr("パスワード入力に戻る", "Return to password entry")}</a>}
    {!restart && (step === "email" || step === "password" || factorMethod) && <form id="form" onSubmit={submit} aria-busy={busy}>
      {step === "email" && <TextField
        id="email"
        name="email"
        label={tr("メールアドレス", "Email address")}
        suffix={<span id="login-email-domain" className="login-email-domain">{schoolEmailSuffix}</span>}
        aria-describedby="login-email-domain"
        inputMode="email"
        autoCapitalize="none"
        spellCheck={false}
        invalid={Boolean(error)}
        showLabel
        required
        autoComplete="username"
        value={email}
        onChange={(value) => { setEmail(schoolEmailLocalPart(value)); setError(""); }}
        autoFocus
      />}
      {step === "password" && <TextField id="password" type="password" label={tr("パスワード", "Password")} showLabel required autoComplete="current-password" value={password} onChange={setPassword} autoFocus />}
      {factorMethod && <MfaCodeField key={factorMethod} method={factorMethod} value={factor} onChange={setFactor} />}
      <div className="actions">
        <Button id="submit" type="submit" variant="Primary" fullWidth disabled={busy} aria-busy={submitBusy}>
          <BusyLabel busy={submitBusy}>
            {sendingCode && submitBusy ? sendingLabel : step === "email" ? tr("次へ", "Next") : step === "mfa" ? tr("認証してログイン", "Verify and sign in") : tr("ログイン", "Sign in")}
          </BusyLabel>
        </Button>
      </div>
      {method === "code" && <Button id={step === "mfa" ? "mfa-send-code" : "send-code"} type="button" fullWidth onClick={() => void sendCode()} disabled={busy} aria-busy={sendingCode}>
        <BusyLabel busy={sendingCode}>{sendingCode ? sendingLabel : delivery === "requested" ? tr("メールコードを再送", "Resend email code") : delivery === "failed" ? tr("送信をやり直す", "Try sending again") : tr("メールコードを送信", "Send email code")}</BusyLabel>
      </Button>}
    </form>}
    {(showMethodOptions || showPasskeyButton || (step === "password" && !flow?.methodStep)) && <div className="alternative-actions">
      {showMethodOptions && loginMethods.includes("code") && <Button type="button" fullWidth onClick={() => void sendCode(true)} disabled={busy} aria-busy={sendingCode}><BusyLabel busy={sendingCode}>{sendingCode ? sendingLabel : tr("メールコードを使う", "Use email code")}</BusyLabel></Button>}
      {showMethodOptions && loginMethods.includes("totp") && <Button type="button" fullWidth onClick={() => selectMethod("totp")} disabled={busy}>{tr("認証アプリを使う", "Use an authenticator app")}</Button>}
      {step === "password" && !flow?.methodStep && <Button type="button" fullWidth onClick={() => location.assign("/mail-code")} disabled={busy}>{tr("パスワードなしで続ける", "Continue without a password")}</Button>}
      {showPasskeyButton && <>
        <Button id="passkey" type="button" fullWidth onClick={() => void passkeyLogin()} disabled={busy || passkeyAvailability !== "available"} aria-describedby={showPasskeyBrowserHelp ? "passkey-browser-help" : passkeyAvailability === "unavailable" ? "passkey-unavailable" : undefined}><BusyLabel busy={busyAction === "passkey"}>{tr("パスキーを使う", "Use a passkey")}</BusyLabel></Button>
        {showPasskeyBrowserHelp && <PasskeyBrowserHelp />}
        {passkeyAvailability === "unavailable" && <p id="passkey-unavailable">{tr("このブラウザはパスキーに対応していません。", "This browser does not support passkeys.")}</p>}
      </>}
      {showMethodOptions && loginMethods.includes("recovery") && <Button type="button" fullWidth onClick={() => selectMethod("recovery")} disabled={busy}>{tr("復旧コードを使う", "Use a recovery code")}</Button>}
    </div>}
    {step === "mail-code" && loginMethods.length > 1 && method && <div className="alternative-actions">
      <Button type="button" fullWidth onClick={() => selectMethod(null)} disabled={busy}>{tr("ログイン方法を選び直す", "Choose another sign-in method")}</Button>
    </div>}
    {!restart && step === "mfa" && mfaMethods.length > 1 && <div className="alternative-actions">
      {method === "recovery"
        ? <Button type="button" fullWidth onClick={() => selectMethod(defaultMfaMethod)} disabled={busy}>{tr("通常の認証方法に戻る", "Return to your usual method")}</Button>
        : mfaMethods.includes("recovery") && <Button type="button" fullWidth onClick={() => selectMethod("recovery")} disabled={busy}>{tr("復旧コードを使う", "Use a recovery code")}</Button>}
      {mfaMethods.includes("totp") && mfaMethods.includes("code") && method !== "recovery" &&
        <Button type="button" fullWidth onClick={() => method === "totp" ? void sendCode(true) : selectMethod("totp")} disabled={busy} aria-busy={method === "totp" && sendingCode}>
          <BusyLabel busy={method === "totp" && sendingCode}>{method === "totp" ? (sendingCode ? sendingLabel : tr("メールコードを使う", "Use email code")) : tr("認証アプリを使う", "Use an authenticator app")}</BusyLabel>
        </Button>}
    </div>}
    {!restart && (step === "mfa" || (step === "mail-code" && !flow?.methodStep)) && <p className="footer-note"><a href="/password">{tr("パスワード入力に戻る", "Return to password entry")}</a></p>}
    <AuthFooter />
  </main></CharcoalProvider>;
}

const securitySection: SecurityDetailSection | null = securityDetailSection(new URLSearchParams(location.search).get("section"));
const registryVerification = new URLSearchParams(location.search).get("section") === "oauth-registry";
const verificationDestination = registryVerification ? "/oauth-registry" : securityDetailURL(securitySection);
const verificationLogin = registryVerification ? "/login?next=oauth-registry" : securityLoginURL(securitySection);

function SecurityMfaApp() {
  const locale = useLocale();
  const [status, setStatus] = useState<StepUpStatus | null>(null);
  const [method, setMethod] = useState<StepUpMethod>("email");
  const [code, setCode] = useState("");
  const [sent, setSent] = useState(false);
  const [busyAction, setBusyAction] = useState<"send" | "verify" | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const busy = busyAction !== null;

  useEffect(() => {
    document.title = `${tr("2段階認証", "Two-factor authentication")} | ${tr("Taskly 認証", "Taskly Authentication")}`;
  }, [locale]);

  useEffect(() => {
    if (!securitySection && !registryVerification) { location.replace("/security"); return; }
    async function loadStatus() {
      try {
        const response = await request("/auth/security/step-up/status");
        if (response.status === 401) { location.assign(verificationLogin); return; }
        if (!response.ok) throw new Error("status unavailable");
        const value = await json<StepUpStatus>(response);
        if ((!registryVerification && !value.required) || value.verified) { location.replace(verificationDestination); return; }
        const methods = value.methods.filter((candidate) => candidate === "email" || candidate === "totp" || candidate === "recovery");
        if (methods.length === 0) throw new Error("no verification method");
        setStatus({ ...value, methods });
        setMethod(methods[0]!);
      } catch {
        setError(tr("追加認証の状態を確認できませんでした。ページを再読み込みしてください。", "Could not check your verification status. Please reload the page."));
      } finally { setLoading(false); }
    }
    void loadStatus();
  }, []);

  async function sendCode() {
    if ((!securitySection && !registryVerification) || !status?.methods.includes("email") || busy) return;
    setBusyAction("send"); setError(""); setNotice("");
    try {
      const response = await request("/auth/security/step-up/request-code", {});
      if (response.status === 401) {
        const payload = await json<{ error?: string }>(response).catch((): { error?: string } => ({}));
        if (payload.error === "login_required") { location.assign(verificationLogin); return; }
      }
      if (!response.ok) throw new Error(tr("確認コードを送信できませんでした。しばらくしてからお試しください。", "Could not send a verification code. Please try again later."));
      setSent(true);
      setNotice(tr("登録メールアドレスへ確認コードを送信しました。", "A verification code was sent to your registered email address."));
    } catch (cause) {
      setError(cause instanceof Error && !(cause instanceof TypeError) ? cause.message : tr("確認コードを送信できませんでした。", "Could not send a verification code."));
    } finally { setBusyAction(null); }
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if ((!securitySection && !registryVerification) || !status?.methods.includes(method) || busy) return;
    setBusyAction("verify"); setError(""); setNotice("");
    try {
      const response = await request("/auth/security/step-up/verify", { method, code });
      if (!response.ok) {
        const payload = await json<{ error?: string }>(response).catch((): { error?: string } => ({}));
        if (response.status === 401 && payload.error === "login_required") { location.assign(verificationLogin); return; }
        throw new Error(payload.error === "rate_limited"
          ? tr("試行回数の上限です。時間をおいてください。", "Too many attempts. Please try again later.")
          : tr("コードを確認できませんでした。入力内容と有効期限を確認してください。", "Could not verify the code. Check the code and its expiration time."));
      }
      location.replace(verificationDestination);
    } catch (cause) {
      setError(cause instanceof Error && !(cause instanceof TypeError) ? cause.message : tr("本人確認を完了できませんでした。", "Could not complete verification."));
    } finally { setBusyAction(null); }
  }

  return <CharcoalProvider><main>
    <AuthHeader />
    <p className="eyebrow">{registryVerification ? tr("OAuth 管理", "OAuth administration") : tr("認証設定", "Security settings")}</p>
    <h1>{tr("2段階認証", "Two-factor authentication")}</h1>
    <p>{tr("設定を変更する前に本人確認をしてください。確認後5分間、設定を変更できます。", "Verify your identity before changing settings. You can make changes for five minutes afterward.")}</p>
    {loading && !error && <LoadingStatus>{tr("追加認証の状態を読み込んでいます。", "Loading verification status.")}</LoadingStatus>}
    <MfaFeedback error={error} notice={notice} />
    {status && <>
      <MfaMethodSelector method={method} methods={status.methods} onChange={(value) => { setMethod(value as StepUpMethod); setCode(""); }} />
      {method === "email" && <div className="actions"><Button type="button" fullWidth onClick={() => void sendCode()} disabled={busy}><BusyLabel busy={busyAction === "send"}>{sent ? tr("コードを再送信", "Resend code") : tr("登録メールへコードを送信", "Send code to registered email")}</BusyLabel></Button></div>}
      {(method !== "email" || sent) && <form id="form" onSubmit={(event) => void verify(event)} aria-busy={busy}>
        <MfaCodeField key={method} method={method} value={code} onChange={setCode} />
        <div className="actions"><Button id="submit" type="submit" variant="Primary" fullWidth disabled={busy}><BusyLabel busy={busyAction === "verify"}>{tr("確認する", "Verify")}</BusyLabel></Button></div>
      </form>}
    </>}
    <p className="footer-note"><a href={registryVerification ? "/oauth-registry" : "/security"}>{registryVerification ? tr("OAuth 管理に戻る", "Back to OAuth administration") : tr("認証設定に戻る", "Back to security settings")}</a></p>
    <AuthFooter />
  </main></CharcoalProvider>;
}

if (flow?.methodStep && isLoginMethodStep(step) && step !== flow.methodStep) {
  location.replace(`/${flow.methodStep}`);
} else {
  createRoot(document.getElementById("app")!).render(<LocaleRoot component={securityMode ? SecurityMfaApp : LoginApp} />);
}
