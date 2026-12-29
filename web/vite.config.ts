import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { VitePWA } from "vite-plugin-pwa";
import { defineConfig } from "vitest/config";

function keepGitkeep() {
  return {
    name: "keep-gitkeep",
    closeBundle() {
      writeFileSync(resolve(import.meta.dirname, "dist/.gitkeep"), "");
    },
  };
}

const tlsCert = process.env.VITE_TLS_CERT;
const tlsKey = process.env.VITE_TLS_KEY;
const httpsConfig =
  tlsCert && tlsKey
    ? {
        cert: readFileSync(tlsCert),
        key: readFileSync(tlsKey),
      }
    : undefined;

export default defineConfig({
  clearScreen: false,
  plugins: [
    react(),
    tailwindcss(),
    VitePWA({
      registerType: "autoUpdate",
      // An external register script; "inline" would break the CSP.
      injectRegister: "script",
      includeAssets: [
        "icon.svg",
        "pwa-192x192.png",
        "pwa-512x512.png",
        "pwa-maskable-512x512.png",
        "IBM-Plex-LICENSE.txt",
      ],
      manifest: {
        name: "Wicket",
        short_name: "Wicket",
        description: "Self-hosted, decentralized 1-on-1 chat",
        display: "standalone",
        start_url: "/",
        scope: "/",
        theme_color: "#F2F6F9",
        background_color: "#FFFFFF",
        icons: [
          {
            src: "/pwa-192x192.png",
            sizes: "192x192",
            type: "image/png",
          },
          {
            src: "/pwa-512x512.png",
            sizes: "512x512",
            type: "image/png",
          },
          {
            src: "/pwa-maskable-512x512.png",
            sizes: "512x512",
            type: "image/png",
            purpose: "maskable",
          },
          {
            src: "/icon.svg",
            sizes: "any",
            type: "image/svg+xml",
          },
        ],
      },
      workbox: {
        globPatterns: ["**/*.{js,css,html,woff2,wasm}"],
        navigateFallback: "/index.html",
        navigateFallbackDenylist: [
          /^\/wicket\.v1\./,
          /^\/invite(?:$|[/?#])/,
          /^\/healthz$/,
        ],
      },
    }),
    keepGitkeep(),
  ],
  server: {
    ...(httpsConfig ? { https: httpsConfig } : {}),
    proxy: {
      "/wicket.v1.": "http://127.0.0.1:8080",
      "/invite": "http://127.0.0.1:8080",
      "/healthz": "http://127.0.0.1:8080",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
