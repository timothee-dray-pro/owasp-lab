import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const collector = process.env.COLLECTOR_URL ?? "http://127.0.0.1:4000";

// The browser only talks to its own origin: /api and /socket.io are proxied to the
// collector (Vite in development, nginx in Docker). No CORS, session cookie first-party.
const proxy = {
  "/api": { target: collector, changeOrigin: true, rewrite: (path: string) => path.replace(/^\/api/, "") },
  "/socket.io": { target: collector, ws: true, changeOrigin: true },
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { host: "127.0.0.1", port: 5173, proxy },
  preview: { host: "127.0.0.1", port: 4173, proxy },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.tsx", "src/**/*.test.ts"],
    css: false,
  },
});
