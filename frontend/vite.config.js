import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const apiProxy = {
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
};

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5200,
    strictPort: true,
    allowedHosts: true,
    headers: {
      "Cache-Control": "no-store",
    },
    proxy: apiProxy,
  },
  preview: {
    port: 5200,
    strictPort: true,
    allowedHosts: true,
    proxy: apiProxy,
  },
});
