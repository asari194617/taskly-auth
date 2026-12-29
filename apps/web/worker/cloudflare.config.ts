import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "taskly-auth-ui",
    compatibilityDate: "2026-12-22",
    entrypoint: "./discovery.mjs",
    workersDev: false,
    previewUrls: false,
    assets: { htmlHandling: "auto-trailing-slash", runWorkerFirst: ["/login", "/login/", "/.well-known/*", "/robots.txt", "/sitemap.xml"] },
    env: { ASSETS: bindings.assets() },
    triggers: [triggers.fetch({ pattern: "auth.taskly.iy0306.com/*", zone: "iy0306.com" })],
  },
});
