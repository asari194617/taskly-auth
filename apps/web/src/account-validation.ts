import { tr } from "./i18n.ts";

const utf8 = new TextEncoder();
const displayNameLimit = 255;
const passwordLimit = 72;
const minimumPasswordLength = 8;

export function displayNameHint(): string {
  return tr(
    `前後の空白を除いて${displayNameLimit}バイト以内（UTF-8）で入力してください。`,
    `Use up to ${displayNameLimit} UTF-8 bytes, excluding leading and trailing whitespace.`,
  );
}

export function passwordHint(): string {
  return tr(
    `${minimumPasswordLength}文字以上、${passwordLimit}バイト以内（UTF-8）で入力してください。`,
    `Use at least ${minimumPasswordLength} characters and at most ${passwordLimit} UTF-8 bytes.`,
  );
}

export function displayNameError(name: string): string {
  // Match strings.TrimSpace on the server before measuring the display name.
  const trimmed = name.match(/\P{White_Space}(?:.*\P{White_Space})?/su)?.[0];
  if (!trimmed) return tr("表示名に空白以外の文字を入力してください。", "Enter a display name with at least one non-space character.");
  const excess = utf8.encode(trimmed).length - displayNameLimit;
  if (excess <= 0) return "";
  return tr(
    `表示名が上限の${displayNameLimit}バイトを超えています。前後の空白を除いて、あと${excess}バイト以上短くしてください。`,
    `Your display name exceeds the ${displayNameLimit}-byte limit. Remove at least ${excess} more byte${excess === 1 ? "" : "s"}, excluding surrounding whitespace.`,
  );
}

export function newPasswordError(password: string): string {
  if (!/\P{White_Space}/u.test(password)) {
    return tr("新しいパスワードに空白以外の文字を含めてください。", "Include a non-space character in your new password.");
  }
  const excess = utf8.encode(password).length - passwordLimit;
  if (excess > 0) return tr(
    `新しいパスワードが上限の${passwordLimit}バイトを超えています。あと${excess}バイト以上短くしてください。`,
    `Your new password exceeds the ${passwordLimit}-byte limit. Remove at least ${excess} more byte${excess === 1 ? "" : "s"}.`,
  );
  if (Array.from(password).length < minimumPasswordLength) {
    return tr(`新しいパスワードは${minimumPasswordLength}文字以上にしてください。`, `Use at least ${minimumPasswordLength} characters for your new password.`);
  }
  return "";
}
