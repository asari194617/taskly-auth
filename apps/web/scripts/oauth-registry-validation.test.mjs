import assert from "node:assert/strict";
import test from "node:test";
import { clientIDError, parseExchanges, secretError } from "../src/oauth-registry-validation.ts";

globalThis.document = { documentElement: { lang: "ja" } };

test("Client ID errors distinguish missing, invalid and duplicate values", () => {
  const used = new Set(["existing"]);
  assert.equal(clientIDError("A0._~-", used), "");
  assert.equal(clientIDError("x".repeat(128), used), "");
  assert.match(clientIDError("", used), /空欄/);
  assert.match(clientIDError("x".repeat(129), used), /128文字/);
  assert.match(clientIDError("in valid", used), /半角英数字/);
  assert.match(clientIDError("existing", used), /重複/);
});

test("only an existing secret may be retained by leaving the field empty", () => {
  assert.equal(secretError("", true), "");
  assert.match(secretError("", false), /空欄/);
  for (const existing of [true, false]) {
    assert.match(secretError("x".repeat(31), existing), /32〜1024バイト/);
    assert.equal(secretError("x".repeat(32), existing), "");
    assert.equal(secretError("あ".repeat(341) + "a", existing), "");
    assert.match(secretError("あ".repeat(341) + "ab", existing), /32〜1024バイト/);
    assert.match(secretError("　" + "x".repeat(32), existing), /空白/);
    assert.match(secretError("x".repeat(32) + " ", existing), /空白/);
  }
});

test("JSON syntax and non-array values get separate, non-sensitive guidance", () => {
  assert.match(parseExchanges("{").error, /構文/);
  assert.match(parseExchanges("{}").error, /配列/);
  assert.deepEqual(parseExchanges("[]").exchanges, []);
  assert.deepEqual(parseExchanges('[{"scopes":{}}]').exchanges, [{ scopes: {} }]);
  assert.doesNotMatch(parseExchanges("sensitive").error, /sensitive/);
  assert.doesNotMatch(secretError("sensitive", false), /sensitive/);
});

test("English messages explain the same constraints", () => {
  document.documentElement.lang = "en";
  try {
    assert.match(clientIDError("bad id", new Set()), /1–128/);
    assert.match(secretError("short", false), /32–1024 UTF-8 bytes/);
    assert.match(parseExchanges("{}").error, /JSON array/);
  } finally {
    document.documentElement.lang = "ja";
  }
});
