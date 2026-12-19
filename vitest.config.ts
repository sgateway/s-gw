import os from "node:os";
import path from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
    exclude: ["tests/fixtures/**"],
    setupFiles: ["tests/setup.ts"],
    restoreMocks: true,
    // Hosted CI runners (Linux and Windows) take 3-10 s on ordinary CLI, store and
    // installer tests and push a different one past vitest's 5 s default on most runs.
    testTimeout: 30_000,
    hookTimeout: 30_000,
    env: {
      SGW_DISABLE_UPDATE_CHECK: "1",
      SGW_DISABLE_KEYCHAIN: "1",
      SGW_DISABLE_ONEPASSWORD_BACKUP: "1",
      SGW_TEST_MODE: "1",
      SGW_TEST_LIVE_HOME: path.join(os.homedir(), ".s-gw")
    }
  }
});
