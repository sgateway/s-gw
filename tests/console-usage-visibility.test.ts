import { describe, expect, it } from "vitest";
import { runInNewContext } from "node:vm";
import { clippedByBounds } from "./console-usage-visibility.js";

describe("credential usage visibility bounds", () => {
  const bounds = { left: 0, right: 100, top: 0, bottom: 100 };

  it("checks only the clipped axis, including the focus outline", () => {
    const verticalOverflow = { left: 20, right: 80, top: -5, bottom: 105 };
    const horizontalOverflow = { left: -5, right: 105, top: 20, bottom: 80 };
    expect(clippedByBounds(verticalOverflow, bounds, "hidden", "visible")).toBe(false);
    expect(clippedByBounds(verticalOverflow, bounds, "visible", "hidden")).toBe(true);
    expect(clippedByBounds(horizontalOverflow, bounds, "visible", "clip")).toBe(false);
    expect(clippedByBounds(horizontalOverflow, bounds, "clip", "visible")).toBe(true);
    expect(clippedByBounds({ left: 1, right: 99, top: 20, bottom: 80 }, bounds, "auto", "visible", 2)).toBe(true);
    expect(clippedByBounds({ left: 20, right: 80, top: 1, bottom: 99 }, bounds, "auto", "visible", 2)).toBe(false);
  });

  it("runs the same helper when serialized into the browser", () => {
    const browserHelper = runInNewContext(`(${clippedByBounds.toString()})`) as typeof clippedByBounds;
    expect(browserHelper({ left: 10, right: 90, top: -1, bottom: 101 }, bounds, "hidden", "visible")).toBe(false);
    expect(browserHelper({ left: 10, right: 90, top: -1, bottom: 101 }, bounds, "visible", "hidden")).toBe(true);
  });
});
