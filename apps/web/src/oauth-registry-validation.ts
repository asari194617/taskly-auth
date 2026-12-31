import { tr } from "./i18n.ts";

export function clientIDHint(): string {
  return tr(
    "半角英数字と . _ ~ - のみで、1〜128文字の重複しないIDを入力してください。",
    "Use a unique ID of 1–128 letters (A–Z, a–z), digits (0–9), or . _ ~ -.",
  );
}

export function clientIDError(id: string, used: Set<string>): string {
  if (!id) return tr("Client ID が空欄です。", "Client ID is empty. ") + clientIDHint();
  if (!/^[A-Za-z0-9._~-]{1,128}$/.test(id)) return tr("Client ID の形式が正しくありません。", "Invalid Client ID. ") + clientIDHint();
  if (used.has(id)) return tr("Client ID が重複しています。別のIDを入力してください。", "This Client ID is already in use. Enter a different ID.");
  return "";
}

export function secretHint(keepExisting: boolean): string {
  const format = tr("前後に空白を含めず、32〜1024バイト（UTF-8）で入力してください。", "Use 32–1024 UTF-8 bytes with no leading or trailing whitespace.");
  return keepExisting ? tr("空欄で現在の値を保持します。", "Leave blank to keep the current secret. ") + format : format;
}

export function secretError(value: string, keepExisting: boolean): string {
  if (!value) return keepExisting ? "" : tr("シークレットが空欄です。", "Secret is empty. ") + secretHint(false);
  // Match restoreSecrets in cmd/auth/oauth_registry_admin.go without echoing the secret.
  const size = new TextEncoder().encode(value).length;
  if (size < 32 || size > 1024) return tr("シークレットの長さが範囲外です。", "Invalid secret length. ") + secretHint(false);
  if (/^\p{White_Space}|\p{White_Space}$/u.test(value)) return tr("シークレットの前後の空白を取り除いてください。", "Remove leading and trailing whitespace from the secret.");
  return "";
}

export function parseExchanges(value: string) {
  let data: unknown;
  try {
    data = JSON.parse(value);
  } catch {
    return { error: tr("委任規則のJSONの構文が正しくありません。括弧や引用符、カンマを確認してください。", "Invalid JSON in token exchange rules. Check brackets, quotes and commas.") };
  }
  if (!Array.isArray(data)) {
    return { error: tr("委任規則はJSONの配列で入力してください。規則がない場合は [] とします。", "Enter token exchange rules as a JSON array. Use [] if there are no rules.") };
  }
  return { exchanges: data };
}
