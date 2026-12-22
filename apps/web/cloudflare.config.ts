import { defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "taskly-auth-ui",
    compatibilityDate: "2026-12-22",
    workersDev: false,
    previewUrls: false,
    assets: { htmlHandling: "auto-trailing-slash" },
    triggers: [triggers.fetch({ pattern: "auth.taskly.iy0306.com/*", zone: "iy0306.com" })],
  },
});
