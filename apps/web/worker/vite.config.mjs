import { existsSync } from "node:fs";
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";

if (!existsSync("../dist/login.html")) throw new Error("Build Taskly Auth UI before packaging its Worker");

export default defineConfig({
  publicDir: "../dist",
  build: { outDir: ".cloudflare/dist" },
  plugins: [cloudflare()],
});
