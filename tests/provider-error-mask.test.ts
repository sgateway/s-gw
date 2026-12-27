import { describe, expect, it } from "vitest";
import { maskSubmittedValue } from "../src/provider-error-mask.js";

describe("provider error masking", () => {
  it("leaves a message without the value alone", () => {
    expect(maskSubmittedValue("Unlock the user keyring.", "SYNTHETIC-VALUE")).toBe("Unlock the user keyring.");
  });

  it("keeps every other character when each given marker would spell the value again", () => {
    const message = "Keyring locked. Helper echoed e]abab. Run s-gw unlock first.";
    const masked = maskSubmittedValue(message, "e]ab", ["[submitted value]"]);
    expect(masked).toBe("Keyring locked. Helper echoed *ab. Run s-gw unlock first.");
  });

  it("keeps the text between spans when the fallback is needed for several spans", () => {
    const message = "Unlock the keyring. xx#x#xx#x#x Run s-gw unlock.";
    expect(maskSubmittedValue(message, "x#x#", ["#"])).toBe("Unlock the keyring. x*x*x Run s-gw unlock.");
  });

  it("falls back to a character the value does not use", () => {
    expect(maskSubmittedValue("Got hidden, unlock first.", "hidden", ["[hidden]"])).toBe("Got *, unlock first.");
    expect(maskSubmittedValue("Got a*~^#b and a*~^#bb.", "a*~^#b", [])).toBe("Got \u2022 and \u2022b.");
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

  it("never re-spells the value or drops uncovered text, whatever the markers", () => {
    const markerSets = [undefined, ["[submitted value]"], ["#"], ["e]"], ["[hidden]", "<masked>"]];
    const values = ["e]ab", "#e]x", "x#x#", "*~^#", "]#]#", "a#a#a", "<ma#"];
    const bits = ["", "e]", "]", "#", "x", "ab", "*", "<m", "d>"];
    for (const masks of markerSets) {
      for (const value of values) {
        for (const head of bits) {
          for (const tail of bits) {
            const message = `pre ${head}${value}${tail}${value}${head} post`;
            const masked = maskSubmittedValue(message, value, masks);
            expect(masked.includes(value)).toBe(false);
            expect(masked.startsWith("pre ")).toBe(true);
            expect(masked.endsWith(" post")).toBe(true);
          }
        }
      }
    }
  });
});
