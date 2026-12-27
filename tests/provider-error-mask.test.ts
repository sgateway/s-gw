import { describe, expect, it } from "vitest";
import { maskSubmittedValue } from "../src/provider-error-mask.js";

describe("provider error masking", () => {
  it("leaves a message without the value alone", () => {
    expect(maskSubmittedValue("Unlock the user keyring.", "SYNTHETIC-VALUE")).toBe("Unlock the user keyring.");
  });

  it("hides only the neighbouring text that would spell the value again", () => {
    const message = "Keyring locked. Helper echoed e]abab. Run s-gw unlock first.";
    const masked = maskSubmittedValue(message, "e]ab", ["[submitted value]"]);
    expect(masked).toBe("Keyring locked. Helper echoed[submitted value]b. Run s-gw unlock first.");
    expect(masked.includes("e]ab")).toBe(false);
  });

  it("uses # when every given marker holds the value", () => {
    const masked = maskSubmittedValue("Got hidden, unlock first.", "hidden", ["[hidden]"]);
    expect(masked).toBe("Got #, unlock first.");
  });

  it("never returns a supported form of the value", () => {
    const values = ["e]ab", "[submitted value]", "submitted", "XYXY", "#abc", "lue]", "n]ab"];
    const tails = ["", "ab", "abab", "]", "e]", "XY", "ue]", "n]"];
    for (const value of values) {
      for (const head of tails) {
        for (const tail of tails) {
          const message = `pre ${head}${value}${tail} post`;
          const masked = maskSubmittedValue(message, value);
          expect(masked.includes(value)).toBe(false);
          expect(masked.startsWith("pre ")).toBe(true);
          expect(masked.endsWith(" post")).toBe(true);
        }
      }
    }
  });
});
