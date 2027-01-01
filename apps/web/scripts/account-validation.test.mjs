import assert from "node:assert/strict";
import test from "node:test";
import { displayNameError, newPasswordError } from "../src/account-validation.ts";

globalThis.document = { documentElement: { lang: "ja" } };

test("display names use the UTF-8 size after trimming surrounding whitespace", () => {
  assert.equal(displayNameError("a".repeat(255)), "");
  assert.equal(displayNameError("　" + "あ".repeat(85) + " "), "");
  assert.match(displayNameError("a".repeat(256)), /あと1バイト/);
  assert.match(displayNameError("あ".repeat(86)), /あと3バイト/);
  assert.match(displayNameError("　 \t"), /空白以外/);
  assert.match(displayNameError(""), /空白以外/);
});

test("passwords count Unicode code points for the minimum and raw UTF-8 bytes for the maximum", () => {
  assert.match(newPasswordError("🔑".repeat(7)), /8文字以上/);
  assert.equal(newPasswordError("🔑".repeat(8)), "");
  assert.equal(newPasswordError("a".repeat(72)), "");
  assert.equal(newPasswordError("あ".repeat(24)), "");
  assert.match(newPasswordError("a".repeat(72) + " "), /あと1バイト/);
  assert.match(newPasswordError("あ".repeat(25)), /あと3バイト/);
  assert.match(newPasswordError("　".repeat(8)), /空白以外/);
});

test("English error messages identify the field and how much to shorten it", () => {
  document.documentElement.lang = "en";
  try {
    assert.match(displayNameError("a".repeat(256)), /display name.*1 more byte,/);
    assert.match(newPasswordError("あ".repeat(25)), /new password.*3 more bytes\./);
  } finally {
    document.documentElement.lang = "ja";
  }
});
