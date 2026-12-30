import { defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "mandate-edge-agent-auth",
    compatibilityDate: "2026-10-01",
    entrypoint: "worker.mjs",
  },
});
