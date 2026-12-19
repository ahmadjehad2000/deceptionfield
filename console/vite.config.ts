import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { configDefaults, defineConfig } from "vitest/config";

const rf = fileURLToPath(new URL("../deceptionfield/static/rf", import.meta.url));

export default defineConfig({
  base: "/static/console/",
  plugins: [react()],
  resolve: { alias: { "@rf": rf } },
  server: {
    fs: { allow: [".."] },
    proxy: {
      "/api": "http://127.0.0.1:19720",
      "/login": "http://127.0.0.1:19720",
      "/logout": "http://127.0.0.1:19720",
    },
  },
  build: {
    outDir: "../deceptionfield/static/console",
    emptyOutDir: true,
  },
  test: { environment: "jsdom", globals: true, setupFiles: ["./src/test/setup.ts"], exclude: [...configDefaults.exclude, "e2e/**"] },
});
