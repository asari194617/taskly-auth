import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";

const source = await readFile(new URL("../src/login-flow.ts", import.meta.url), "utf8");
const compiled = stripTypeScriptTypes(source, { mode: "strip" });
const { startFlow, loadFlow, saveFlow, finishFlow, isCurrentOAuthRequest, loginPageContext, normalizeLoginEmail, parseLoginMfaMethods, parseLoginMethods, schoolEmailLocalPart, securityDetailSection, securityDetailURL, securityLoginURL, securityMfaURL } = await import(`data:text/javascript,${encodeURIComponent(compiled)}`);
const storage = () => {
  const values = new Map();
  return { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => values.set(key, value), removeItem: (key) => values.delete(key) };
};
const requestID = "a".repeat(43);

test("login accepts the local part or a full address at the school domain", () => {
  assert.equal(normalizeLoginEmail(" Student01 "), "student01@nagaoka-ct.ac.jp");
  assert.equal(normalizeLoginEmail("Student+Tag@NAGAOKA-CT.AC.JP"), "student+tag@nagaoka-ct.ac.jp");
  assert.equal(schoolEmailLocalPart(" Student01@NAGAOKA-CT.AC.JP "), "Student01");
  assert.equal(schoolEmailLocalPart("student@example.org"), "student@example.org");
  for (const invalid of ["", "   ", "@nagaoka-ct.ac.jp", "first last", "user@", "user@example.com", "user@nagaoka-ct.ac.jp.example.com", "user@@nagaoka-ct.ac.jp"]) {
    assert.equal(normalizeLoginEmail(invalid), null);
  }
});

test("OAuth context and email stay in tab storage across page navigation", () => {
  const tab = storage();
  const flow = startFlow(`?request_id=${requestID}`, tab);
  assert.equal(flow.requestID, requestID);
  flow.email = "test@example.com";
  flow.methodStep = "mail-code";
  flow.challenge = "challenge";
  saveFlow(flow, tab);
  assert.deepEqual(loadFlow(tab), flow);
  assert.equal(startFlow("", tab).email, "");
  assert.equal(loadFlow(tab).challenge, "");
  assert.equal(loadFlow(tab).methodStep, undefined);
  finishFlow(flow, tab);
  assert.equal(loadFlow(tab), null);
});

test("a page restored after OAuth handoff cannot continue or recreate the old request", () => {
  const tab = storage();
  const flow = startFlow(`?request_id=${requestID}`, tab);
  assert.equal(isCurrentOAuthRequest(flow.requestID, tab), true);

  finishFlow(flow, tab);
  assert.equal(isCurrentOAuthRequest(flow.requestID, tab), false);
  assert.equal(startFlow(`?request_id=${flow.requestID}`, tab), null);

  const fresh = startFlow(`?request_id=${"b".repeat(43)}`, tab);
  assert.equal(startFlow(`?request_id=${flow.requestID}`, tab), null);
  assert.equal(isCurrentOAuthRequest(fresh.requestID, tab), true);
  assert.equal(isCurrentOAuthRequest(flow.requestID, tab), false);

  finishFlow(fresh, tab);
  assert.equal(startFlow(`?request_id=${flow.requestID}`, tab), null);
});

test("an unavailable authorization request opens recovery without restarting a stored flow", () => {
  const tab = storage();
  const flow = startFlow(`?request_id=${requestID}`, tab);
  assert.equal(startFlow("?error=authorization_expired", tab), null);
  assert.deepEqual(loadFlow(tab), flow);
});

test("a restored login step keeps its own request identifier for recovery", () => {
  const tab = storage();
  const old = startFlow(`?request_id=${requestID}`, tab);
  assert.deepEqual(loginPageContext(false, "", undefined, tab), { flow: old, requestID });
  finishFlow(old, tab);

  const freshID = "b".repeat(43);
  const fresh = startFlow(`?request_id=${freshID}`, tab);
  assert.deepEqual(loginPageContext(false, "", requestID, tab), { flow: null, requestID });
  assert.deepEqual(loginPageContext(true, "", requestID, tab), { flow: null, requestID });
  assert.deepEqual(loginPageContext(true, `?error=authorization_expired&request_id=${requestID}`, null, tab), { flow: null, requestID });
  assert.deepEqual(loginPageContext(true, "?error=authorization_expired", null, tab), { flow: null, requestID: "" });
  assert.deepEqual(loginPageContext(false, "", freshID, tab), { flow: fresh, requestID: freshID });
});

test("invalid OAuth request and unknown management target are rejected", () => {
  const tab = storage();
  assert.equal(startFlow("?request_id=short", tab), null);
  assert.equal(startFlow("?next=https://example.com", tab), null);
  assert.equal(startFlow("?next=security", tab).next, "security");
  assert.equal(startFlow("?next=login-history", tab).next, "login-history");
});

test("security verification returns only to allowlisted settings sections", () => {
  const tab = storage();
  const flow = startFlow("?next=security&section=passkeys", tab);
  assert.equal(flow.nextSection, "passkeys");
  assert.equal(loadFlow(tab).nextSection, "passkeys");
  assert.equal(securityMfaURL("passkeys"), "/mfa?purpose=security&section=passkeys");
  assert.equal(securityDetailURL(flow.nextSection), "/security?section=passkeys");
  assert.equal(securityLoginURL(flow.nextSection), "/login?next=security&section=passkeys");
  assert.equal(securityDetailSection("https://example.com"), null);
  assert.equal(startFlow("?next=security&section=https%3A%2F%2Fexample.com", tab).nextSection, "");
  const invalid = { ...flow, nextSection: "https://example.com" };
  saveFlow(invalid, tab);
  assert.equal(loadFlow(tab), null);
});

test("password verification supplies only supported login methods", () => {
  assert.deepEqual(parseLoginMfaMethods(["code"]), ["code"]);
  assert.deepEqual(parseLoginMfaMethods(["totp", "recovery"]), ["totp", "recovery"]);
  assert.deepEqual(parseLoginMfaMethods(undefined), ["totp", "code", "recovery"]);
  for (const malformed of [[], ["passkey"], ["totp", "totp"], "code", null]) {
    assert.equal(parseLoginMfaMethods(malformed), null);
  }

  const tab = storage();
  const flow = startFlow(`?request_id=${requestID}`, tab);
  flow.challenge = "challenge";
  flow.mfaMethods = ["code"];
  saveFlow(flow, tab);
  assert.deepEqual(loadFlow(tab).mfaMethods, ["code"]);
  assert.equal(startFlow("", tab).mfaMethods, undefined);
});

test("sign-in choices are preserved as returned, including one or zero available methods", () => {
  assert.deepEqual(parseLoginMethods(["passkey"]), ["passkey"]);
  assert.deepEqual(parseLoginMethods(["code", "recovery"]), ["code", "recovery"]);
  assert.deepEqual(parseLoginMethods([]), []);
  assert.deepEqual(parseLoginMethods(undefined), ["code", "totp", "passkey", "recovery"]);
  for (const invalid of [null, ["password"], ["code", "code"], "passkey"]) {
    assert.equal(parseLoginMethods(invalid), null);
  }

  const tab = storage();
  const flow = startFlow(`?request_id=${requestID}`, tab);
  flow.loginMethods = ["code"];
  flow.mailCodeDelivery = "requested";
  saveFlow(flow, tab);
  assert.deepEqual(loadFlow(tab).loginMethods, ["code"]);
  assert.equal(loadFlow(tab).mailCodeDelivery, "requested");
  const restarted = startFlow("", tab);
  assert.equal(restarted.loginMethods, undefined);
  assert.equal(restarted.mailCodeDelivery, undefined);
});
