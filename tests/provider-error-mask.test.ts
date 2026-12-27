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

  describe("values that use every UTF-16 code unit", () => {
    let every = "";
    for (let code = 0; code < 0x10000; code++) every += String.fromCharCode(code);
    const without = (code: number) => every.slice(0, code) + every.slice(code + 1);

    it("ends, hides the value and keeps the rest of the message", () => {
      const value = `SYNTH${every}`;
      const started = Date.now();
      const masked = maskSubmittedValue(`Unlock the keyring. Value: ${value} Run s-gw unlock.`, value, []);
      expect(Date.now() - started).toBeLessThan(5_000);
      expect(masked.includes(value)).toBe(false);
      expect(masked.startsWith("Unlock the keyring. Value: *")).toBe(true);
      expect(masked.endsWith("* Run s-gw unlock.")).toBe(true);
      expect(/^Unlock the keyring\. Value: \*+ Run s-gw unlock\.$/.test(masked)).toBe(true);
    }, 10_000);

    it("skips characters that a form starts or ends with", () => {
      const value = `*${every}~`;
      const masked = maskSubmittedValue(`a ${value} b ${value} c`, value, []);
      expect(masked.includes(value)).toBe(false);
      expect(/^a \^+ b \^+ c$/.test(masked)).toBe(true);
    }, 10_000);

    it("also ends with the default markers", () => {
      const value = `SYNTH${every}`;
      const masked = maskSubmittedValue(`Invalid value ${value}${value.slice(0, 9)} end`, value);
      expect(masked.includes(value)).toBe(false);
      expect(masked.startsWith("Invalid value ")).toBe(true);
      expect(masked.endsWith(" end")).toBe(true);
    }, 10_000);

    it("uses the one unused code unit, searching from U+2022 and wrapping round", () => {
      for (const code of [0x2022, 0xffff, 0x0000, 0x2021, 0xd800]) {
        const value = `S${without(code)}`;
        const masked = maskSubmittedValue(`x ${value} y`, value, []);
        expect(masked).toBe(`x ${String.fromCharCode(code)} y`);
      }
    }, 20_000);
  });
});
