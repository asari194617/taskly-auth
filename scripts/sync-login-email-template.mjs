import { mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const source = process.argv[2];
if (!source) throw new Error("Pass the path to a built Taskly apps/email-compose directory.");

const composeDir = resolve(source);
const requireFromCompose = createRequire(join(composeDir, "package.json"));
const { render } = await import(pathToFileURL(requireFromCompose.resolve("@react-email/render")));
const { LoginCodeEmail } = await import(pathToFileURL(join(composeDir, "dist/templates/LoginCode.js")));
const { getT } = await import(pathToFileURL(join(composeDir, "dist/get-t.js")));
const destination = fileURLToPath(new URL("../cmd/auth/templates/login-code/", import.meta.url));
const email = "taskly-email-placeholder@example.invalid";
const code = "TASKLY_CODE_PLACEHOLDER";
const expiryMinutes = 49821;
const fixedTime = Date.UTC(2099, 6, 14, 3, 34);

function replaceFields(body) {
  const fields = [
    [email, "{{.Email}}"],
    [code, "{{.Code}}"],
    [String(expiryMinutes), "{{.ExpiryMinutes}}"],
  ];
  for (const [sample, field] of fields) {
    if (!body.includes(sample)) throw new Error(`email-compose output is missing ${field}`);
    body = body.replaceAll(sample, field);
  }
  const stamp = /2099\/07\/14\s+12:34/;
  if (!stamp.test(body)) throw new Error("email-compose output is missing its JST timestamp");
  return body.replace(stamp, "{{.SentAt}}").trimEnd() + "\n";
}

await mkdir(destination, { recursive: true });
const OriginalDate = globalThis.Date;
// Render Layout's JST timestamp as a placeholder so the output is reproducible.
globalThis.Date = class extends OriginalDate {
  constructor(...args) {
    super(...(args.length ? args : [fixedTime]));
  }
};
try {
  for (const locale of ["ja", "en"]) {
    const { t } = await getT("login-code", locale);
    const element = await LoginCodeEmail({ code, email, locale, expiryMinutes });
    const html = replaceFields(await render(element, { pretty: true }));
    const text = replaceFields(await render(element, { plainText: true }));
    await Promise.all([
      writeFile(join(destination, `${locale}.html`), html),
      writeFile(join(destination, `${locale}.txt`), text),
      writeFile(join(destination, `${locale}.subject`), t("subject") + "\n"),
    ]);
  }
} finally {
  globalThis.Date = OriginalDate;
}
