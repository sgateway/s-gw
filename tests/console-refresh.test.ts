import { describe, expect, it, vi } from "vitest";
import { readConsoleSnapshot } from "../src/console-ui/src/lib/console-refresh.js";
import type { ConsoleState } from "../src/console-ui/src/lib/types.js";

describe("console refresh results", () => {
  it("reports success, an empty-message failure, and recovery in order", async () => {
    const initial = { handles: [{ name: "Initial" }] } as unknown as ConsoleState;
    const updated = { handles: [{ name: "Updated" }] } as unknown as ConsoleState;
    const load = vi.fn<() => Promise<ConsoleState>>()
      .mockResolvedValueOnce(initial)
      .mockRejectedValueOnce(new Error(""))
      .mockResolvedValueOnce(updated);

    expect(await readConsoleSnapshot(load)).toEqual({ ok: true, state: initial });
    const failure = await readConsoleSnapshot(load);
    expect(failure).toEqual({ ok: false, error: "Unable to refresh the console." });
    if (failure.ok) throw new Error("Expected refresh failure");
    expect(Boolean(failure.error)).toBe(true);
    expect(await readConsoleSnapshot(load)).toEqual({ ok: true, state: updated });
  });

  it("keeps failure unambiguous for whitespace and unprintable thrown values", async () => {
    const unprintable = { [Symbol.toPrimitive]() { throw new Error("conversion failed"); } };
    for (const error of [new Error("   "), "", null, unprintable]) {
      const result = await readConsoleSnapshot(() => Promise.reject(error));
      expect(result).toEqual({ ok: false, error: "Unable to refresh the console." });
    }
    expect(await readConsoleSnapshot(() => Promise.reject(new Error("Network unavailable"))))
      .toEqual({ ok: false, error: "Network unavailable" });
  });
});
