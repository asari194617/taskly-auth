import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL("../public/theme-init.js", import.meta.url), "utf8");

test("the first paint and live changes follow browser preferences even with saved overrides", () => {
  const root = { dataset: {}, lang: "ja" };
  const document = Object.assign(new EventTarget(), { documentElement: root });
  const media = Object.assign(new EventTarget(), { matches: true });
  const window = Object.assign(new EventTarget(), { matchMedia: () => media });
  const navigator = { languages: ["fr-CA", "en-US"], language: "fr-CA" };
  const localStorage = { getItem: (key) => ({ "taskly-auth-theme": "light", display_lang: "ja" })[key] };

  runInNewContext(source, { document, localStorage, location: { pathname: "/login" }, navigator, window });
  assert.equal(root.dataset.theme, "dark");
  assert.equal(root.lang, "en");

  media.matches = false;
  media.dispatchEvent(new Event("change"));
  assert.equal(root.dataset.theme, "light");

  navigator.languages = ["fr-CA", "ja-JP", "en-US"];
  window.dispatchEvent(new Event("languagechange"));
  assert.equal(root.lang, "ja");

  navigator.languages = ["fr-CA"];
  window.dispatchEvent(new Event("languagechange"));
  assert.equal(root.lang, "en");
});
