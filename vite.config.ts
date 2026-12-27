import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 5183, strictPort: true, host: "localhost", watch: { ignored: ["**/src-tauri/**", "**/target/**"] } },
});
