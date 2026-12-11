import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";

const compile = (source) => stripTypeScriptTypes(source, { mode: "strip" });
const dataURL = (source) => `data:text/javascript,${encodeURIComponent(source)}`;
const events = dataURL(compile(await readFile(new URL("../src/auth-error-event.ts", import.meta.url), "utf8")));
const source = compile(await readFile(new URL("../src/telemetry.ts", import.meta.url), "utf8"));
let sequence = 0;

async function reporter({ dsn = "https://public@example.test/1", mode = "test", throwOnCapture = false, statusCode = 200, flush = true } = {}) {
  const sdk = dataURL(`
    // isolated SDK fixture ${sequence++}
    export const captured = [];
    export const defaultStackParser = () => [];
    export const makeFetchTransport = () => {};
    export class BrowserClient {
      constructor(options) { this.options = options; }
      init() {}
      on(_hook, callback) {
        this.afterSendEvent = callback;
        return () => { this.afterSendEvent = undefined; };
      }
      flush() { return Promise.resolve(${flush}); }
    }
    export class Scope {
      setClient(client) { this.client = client; }
      captureEvent(event) {
        if (${throwOnCapture}) throw new Error("SDK unavailable");
        const sanitized = this.client.options.beforeSend(event);
        captured.push(sanitized);
        this.client.afterSendEvent?.(sanitized, { statusCode: ${statusCode} });
      }
    }
  `);
  const compiled = source.replace('"@sentry/browser"', JSON.stringify(sdk)).replace('"./auth-error-event"', JSON.stringify(events))
    .replaceAll("import.meta.env", JSON.stringify({ VITE_SENTRY_DSN: dsn, MODE: mode }))
    .replaceAll("location.pathname", '"/password"').replaceAll("navigator.userAgent", '"Google app"');
  return { ...(await import(dataURL(compiled))), ...(await import(sdk)) };
}

test("repeated API failures remain deduplicated when each is also caught by the login screen", async () => {
  const { reportAuthError, captured } = await reporter();
  for (let attempt = 0; attempt < 3; attempt++) {
    const cause = new TypeError("private network details");
    reportAuthError("api.network", cause, { endpoint: "/auth/passkey/begin" });
    reportAuthError("passkey.begin", cause);
  }
  assert.equal(captured.length, 1);
  assert.equal(captured[0].tags["auth.operation"], "api.network");
});

test("missing DSN disables reporting", async () => {
  const { reportAuthError, captured } = await reporter({ dsn: "" });
  reportAuthError("passkey.credential", new Error("private details"));
  assert.equal(captured.length, 0);
});

test("SDK failures never propagate into the authentication handler", async () => {
  const { reportAuthError } = await reporter({ throwOnCapture: true });
  assert.doesNotThrow(() => reportAuthError("passkey.credential", new DOMException("private details", "SecurityError")));
});


test("QA test reports the event ID only when the ingest request is accepted", async () => {
  const { sendQASentryTest, captured } = await reporter({ mode: "qa" });
  const first = await sendQASentryTest();
  const second = await sendQASentryTest();
  assert.match(first, /^[a-f0-9]{32}$/);
  assert.notEqual(first, second);
  assert.equal(captured[0].tags["auth.operation"], "qa.test");
  assert.equal(captured[0].event_id, first);
  assert.equal(captured[1].event_id, second);
});

test("QA tests surface rate limits and timeouts instead of reporting success", async () => {
  const rejected = await reporter({ mode: "qa", statusCode: 429 });
  const timedOut = await reporter({ mode: "qa", flush: false, statusCode: undefined });
  await assert.rejects(rejected.sendQASentryTest, /did not accept/);
  await assert.rejects(timedOut.sendQASentryTest, /did not accept/);
});

test("test events require QA mode and a DSN", async () => {
  for (const options of [{ mode: "production" }, { mode: "qa", dsn: "" }]) {
    const { sendQASentryTest, captured } = await reporter(options);
    await assert.rejects(sendQASentryTest, /not configured/);
    assert.deepEqual(captured, []);
  }
});
