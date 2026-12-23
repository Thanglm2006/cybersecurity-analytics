import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5200,
    strictPort: true,
    allowedHosts: true,
    headers: {
      "Cache-Control": "no-store",
    },
    proxy: {
      "/api": {
        target: process.env.VITE_API_PROXY_TARGET || "http://localhost:8091",
        changeOrigin: true,
      },
      "/healthz": {
        target: process.env.VITE_API_PROXY_TARGET || "http://localhost:8091",
        changeOrigin: true,
      },
      "/readyz": {
        target: process.env.VITE_API_PROXY_TARGET || "http://localhost:8091",
        changeOrigin: true,
      },
    },
  },
});
