import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5201,
    allowedHosts: [
      "dw-design.caelestial.cv",
      "dw-design.caelestial.store",
      "dw.caelestial.store",
      "localhost",
      "127.0.0.1",
    ],
  },
});
