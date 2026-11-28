import path from "node:path";
import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: path.join(import.meta.dirname, "wrangler.mcp.jsonc"),
      },
      miniflare: {
        serviceBindings: {
          API: async () =>
            new Response(JSON.stringify({ ok: true, server_now_ms: Date.now() }), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            }),
        },
      },
    }),
  ],
  test: {
    include: ["test/mcp.test.ts"],
  },
});
