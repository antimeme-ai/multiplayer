import path from "node:path";
import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: path.join(import.meta.dirname, "wrangler.jsonc"),
      },
      miniflare: {
        bindings: {
          ALLOW_DEV_FALLBACK_KEK: "1",
          ALLOW_TEST_EMAIL_CODE: "1",
          CLOUD_ACCOUNT_KEK: "vitest-test-cloud-account-kek-0123456789abcdef0123456789abcdef",
        },
      },
    }),
  ],
  test: {
    include: [
      "test/control_plane.test.ts",
      "test/rooms_v2.test.ts",
      "test/wave0_containment.test.ts",
      "test/wave1_hardening.test.ts",
      "test/wave4_oauth.test.ts",
      "test/mls_offboarding.test.ts",
      "test/mp_wasm_mls.test.ts",
      "test/mls_party_do.test.ts",
      "test/room_worker.test.ts",
      "test/party_management_api.test.ts",
    ],
  },
});
