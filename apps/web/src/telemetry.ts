import { BrowserClient, Scope, defaultStackParser, makeFetchTransport } from "@sentry/browser";
import { authErrorEvent, sanitizeAuthEvent, type AuthErrorDetails, type AuthErrorOperation } from "./auth-error-event";

let sentry: { client: BrowserClient; scope: Scope } | undefined;
const reported = new WeakSet<object>();
const fingerprints = new Set<string>();

export function reportAuthError(operation: AuthErrorOperation, cause: unknown, details: AuthErrorDetails = {}): void {
  if (!import.meta.env.VITE_SENTRY_DSN) return;
  try {
    if (cause && typeof cause === "object" && reported.has(cause)) return;
    const event = authErrorEvent(operation, cause, details, location.pathname, navigator.userAgent);
    if (cause && typeof cause === "object") reported.add(cause);
    const fingerprint = JSON.stringify(event.fingerprint);
    if (fingerprints.has(fingerprint)) return;
    const { scope } = authSentry();
    fingerprints.add(fingerprint);
    scope.captureEvent(event);
  } catch { /* Reporting must never interrupt authentication. */ }
}

function authSentry() {
  if (sentry) return sentry;
  const client = new BrowserClient({
    dsn: import.meta.env.VITE_SENTRY_DSN,
    environment: import.meta.env.VITE_SENTRY_ENVIRONMENT || import.meta.env.MODE,
    release: import.meta.env.VITE_SENTRY_RELEASE,
    transport: makeFetchTransport,
    stackParser: defaultStackParser,
    integrations: [],
    maxBreadcrumbs: 0,
    sendClientReports: false,
    dataCollection: { userInfo: false, cookies: false, httpHeaders: false, httpBodies: [], urlQueryParams: false, stackFrameVariables: false, frameContextLines: 0 },
    transportOptions: { fetchOptions: { credentials: "omit", referrerPolicy: "no-referrer" } },
    beforeSend: sanitizeAuthEvent,
  });
  client.init();
  const scope = new Scope();
  scope.setClient(client);
  sentry = { client, scope };
  return sentry;
}

export async function sendQASentryTest(): Promise<string> {
  if (import.meta.env.MODE !== "qa" || !import.meta.env.VITE_SENTRY_DSN) {
    throw new Error("QA Sentry is not configured");
  }

  const { client, scope } = authSentry();
  const event = authErrorEvent("qa.test", new Error(), {}, location.pathname, navigator.userAgent);
  const eventID = crypto.randomUUID().replaceAll("-", "");
  let receivedStatus: number | undefined;
  const unsubscribe = client.on("afterSendEvent", (sent, response) => {
    if (sent.event_id === eventID) receivedStatus = response.statusCode;
  });
  try {
    scope.captureEvent({ ...event, event_id: eventID });
    const flushed = await client.flush(5000);
    if (!flushed || receivedStatus === undefined || receivedStatus < 200 || receivedStatus >= 300) {
      throw new Error("Sentry did not accept the test event");
    }
    return eventID;
  } finally {
    unsubscribe();
  }
}
