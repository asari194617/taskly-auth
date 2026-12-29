import { copyFile, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { listFiles } from "./deploy-plan.mjs";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const dist = resolve(scriptDirectory, "../dist");
const pages = ["login", "password", "mail-code", "mfa", "logout", "passkeys", "security", "profile", "login-history", "consent", "oauth-registry"];

const staticAssets = process.argv.includes("--static-assets");
if (!staticAssets) {
  for (const page of pages) await copyFile(resolve(dist, `${page}.html`), resolve(dist, page));
}

const files = await listFiles(dist);
for (const file of files.filter((name) => name.endsWith(".html") || pages.includes(name))) {
  const html = await readFile(resolve(dist, file), "utf8");
  if (!/<meta\s+name=["']robots["']\s+content=["'][^"']*\bnoindex\b/i.test(html)) {
    throw new Error(`missing noindex meta tag: ${file}`);
  }
}
for (const page of pages) {
  if (!files.includes(staticAssets ? `${page}.html` : page)) throw new Error(`missing page: ${page}`);
}
if (!files.some((file) => /^assets\/.+-[A-Za-z0-9_-]+\.(css|js)$/.test(file))) {
  throw new Error("missing hashed Vite assets");
}
const login = await readFile(resolve(dist, staticAssets ? "login.html" : "login"), "utf8");
if (!login.includes("/assets/")) throw new Error("login page does not reference bundled assets");

if (staticAssets) {
  await writeFile(resolve(dist, "_headers"), `/*
  X-Robots-Tag: noindex, nofollow
  Referrer-Policy: no-referrer
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Permissions-Policy: camera=(), geolocation=(), microphone=()
  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' https://taskly-auth-api.iy0306.com https://o4510197265989632.ingest.us.sentry.io; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
/assets/*
  Cache-Control: public, max-age=31536000, immutable
${["/", ...pages.map((page) => `/${page}`)].map((path) => `${path}\n  Cache-Control: no-cache`).join("\n")}
`);
  await writeFile(resolve(dist, "_redirects"), "/ /login 302\n");
}
