import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveApiTarget() {
  if (process.env.VITE_API_TARGET) {
    return process.env.VITE_API_TARGET;
  }
  const envPath = path.resolve(__dirname, "..", ".env");
  let host = process.env.HOST || "127.0.0.1";
  let port = process.env.PORT || "5000";

  if (fs.existsSync(envPath)) {
    const content = fs.readFileSync(envPath, "utf-8");
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      const key = line.slice(0, eq).trim();
      const val = line.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
      if (key === "PORT" && val) port = val;
      if (key === "HOST" && val) host = val;
    }
  }

  if (host === "0.0.0.0" || host === "::") {
    host = "127.0.0.1";
  }
  return `http://${host}:${port}`;
}

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: resolveApiTarget(),
        changeOrigin: true,
      },
    },
  },
});
