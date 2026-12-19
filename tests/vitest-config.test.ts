import { describe, expect, it } from "vitest";
import config from "../vitest.config.js";

describe("vitest config", () => {
  it("gives every CI platform a per-test and hook timeout that fits hosted runners", () => {
    expect(config.test?.testTimeout).toBe(30_000);
    expect(config.test?.hookTimeout).toBe(30_000);
  });
});
