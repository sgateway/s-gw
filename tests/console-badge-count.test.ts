import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { badgeCount } from "../src/console-ui/src/lib/format.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("sidebar badge counts", () => {
  it("shows the real count instead of capping at 99+", () => {
    expect(badgeCount(1)).toBe("1");
    expect(badgeCount(99)).toBe("99");
    expect(badgeCount(100)).toBe("100");
    expect(badgeCount(285)).toBe("285");
    expect(badgeCount(285)).not.toContain("+");
  });

  it("adds thousands separators for large values", () => {
    expect(badgeCount(1234)).toBe((1234).toLocaleString());
    expect(badgeCount(1234567)).toBe((1234567).toLocaleString());
    expect(badgeCount(12345).replace(/\D/g, "")).toBe("12345");
  });

  it("guards against junk input", () => {
    expect(badgeCount(Number.NaN)).toBe("0");
    expect(badgeCount(-3)).toBe("0");
    expect(badgeCount(7.9)).toBe("7");
  });

  it("wires every console sidebar badge through badgeCount with no cap", async () => {
    const app = await readFile(path.join(repoRoot, "src/console-ui/src/App.tsx"), "utf8");
    expect(app).not.toContain('"99+"');
    expect(app).not.toMatch(/count\s*>\s*99/);
    expect(app).toContain("{badgeCount(count)}");
  });
});
