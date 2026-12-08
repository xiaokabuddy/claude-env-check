import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { localBridgePlugin } from './server/local-bridge.mjs';

export default defineConfig({
  build: {
    outDir: "dist/client",
  },
  optimizeDeps: {
    include: ["react", "react-dom/client"],
  },
  server: {
    host: "127.0.0.1",
    allowedHosts: ["localhost", "127.0.0.1"],
    warmup: {
      clientFiles: ["./src/main.jsx"],
    },
  },
  preview: { host: '127.0.0.1' },
  plugins: [react(), localBridgePlugin()],
});
