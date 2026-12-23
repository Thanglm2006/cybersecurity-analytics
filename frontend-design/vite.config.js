import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5201,
    strictPort: true,
    allowedHosts: true,
    headers: {
      "Cache-Control": "no-store",
    },
  },
  preview: {
    port: 5201,
    strictPort: true,
    allowedHosts: true,
  },
});
