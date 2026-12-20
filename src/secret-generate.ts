import { randomInt } from "node:crypto";

export const GENERATE_CHARSETS = {
  alnum: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
  "alnum-symbols": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-=?@^_",
  hex: "0123456789abcdef",
  digits: "0123456789",
  base64url: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
} as const;

export type GenerateCharset = keyof typeof GENERATE_CHARSETS;

export const DEFAULT_GENERATE_LENGTH = 32;
export const MIN_GENERATE_LENGTH = 8;
export const MAX_GENERATE_LENGTH = 512;

export function parseGenerateCharset(input: string | undefined): GenerateCharset {
  const name = input === undefined ? "alnum" : input;
  if (Object.prototype.hasOwnProperty.call(GENERATE_CHARSETS, name)) {
    return name as GenerateCharset;
  }
  throw new Error(`--charset must be one of: ${Object.keys(GENERATE_CHARSETS).join(", ")}.`);
}

export function parseGenerateLength(input: string | undefined): number {
  if (input === undefined) {
    return DEFAULT_GENERATE_LENGTH;
  }
  if (!/^\d+$/.test(input)) {
    throw new Error("--length must be a whole number.");
  }
  const length = Number(input);
  if (length < MIN_GENERATE_LENGTH || length > MAX_GENERATE_LENGTH) {
    throw new Error(`--length must be between ${MIN_GENERATE_LENGTH} and ${MAX_GENERATE_LENGTH}.`);
  }
  return length;
}

// randomInt rejects out-of-range draws, so every character is uniformly likely.
export function generateSecretValue(length: number, charset: GenerateCharset): string {
  const alphabet = GENERATE_CHARSETS[charset];
  let out = "";
  for (let i = 0; i < length; i++) {
    out += alphabet[randomInt(alphabet.length)];
  }
  return out;
}
