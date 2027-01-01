import { describe, expect, it } from "vitest";
import { sanitizeKnownSecrets, scanText as scanWithOptions } from "../src/scanner.js";
import { scanLocalText } from "../src/gateway.js";
import type { SecretStore } from "../src/store.js";
import type { ScanCandidate } from "../src/types.js";

const scanText: typeof scanWithOptions = (text, getHandle) => scanWithOptions(text, getHandle, { includeOverlapRecipes: true });

function secretLike(...parts: string[]): string {
  return parts.join("");
}

describe("secret detector rule pack", () => {
  it("retains distinct overlapping detector spans in recipe scans", async () => {
    const text = "DATABASE_TOKEN=postgres://svcuser:Qm7Zr!pW9kLx2VbT4@db.internal.test/app";
    const result = await scanText(text, c => `s-gw:test:${c.start}:${c.end}`);
    expect(result.findings.length).toBeGreaterThan(1);
    expect(result.overlapRecipes?.length).toBeGreaterThan(0);
    expect(result.tokenizedText).not.toContain("pW9kLx2VbT4");
    const values = new Map(result.findings.map(f => [f.handle, text.slice(f.start, f.end)]));
    const recipe = result.overlapRecipes![0];
    const recovered = recipe.pieces.map(piece => values.get(piece.handle)!.slice(piece.start, piece.end)).join("");
    expect(recovered).toBe(text.slice(recipe.originalStart, recipe.originalEnd));
  });
  it("defaults to preserving overlapping occurrences while masking isolated repeats", async () => {
    const a = "abcdefghijklmnopqrstuvwx", b = "qrstuvwxyz0123456789ABCD";
    const union = a + b.slice(8);
    const result = await scanWithOptions(`${union}\n${a}\nTOKEN=${a}\nTOKEN=${b}`, c => `h${c.start}`);
    expect(result.tokenizedText.startsWith(`${union}\n<<SGW_SECRET:`)).toBe(true);
    expect(result.overlapRecipes).toBeUndefined();
  });
  it("detects narrowly scoped Markdown provider token labels", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    for (const label of ["**GitHub Token:**", "**GitLab Token**:"]) {
      const text = `${label} ${value}`;
      const result = await scanText(text, () => "s-gw:test:markdown");
      expect(result.findings.map(f => f.ruleId)).toEqual(["SEC-MARKDOWN-PROVIDER-TOKEN"]);
      expect(result.findings[0].start).toBe(text.indexOf(value));
      expect(result.tokenizedText.includes(value)).toBe(false);
    }
  });

  it("does not treat unrelated Markdown labels or longer values as provider tokens", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    for (const text of [`**Build Token:** ${value}`, `**GitHub Commit:** ${value}`, `**GitHub Token:** ${value}more`]) {
      const result = await scanText(text, () => "unexpected");
      expect(result.findings).toHaveLength(0);
    }
  });
  it("does not infer a credential from a standalone Markdown token label", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const result = await scanText(`**Provider Token:** ${value}`, () => "unexpected");
    expect(result.findings).toHaveLength(0);
  });

  it("masks every occurrence of detected values, including overlapping repeats", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const other = "qrstuvwxyz0123456789ABCDEFGHIJKLMN";
    const text = `🔐 ${value} ${other}\nAuthorization: Bearer ${value}\nTOKEN=${other}\n${value}${value}`;
    const result = await scanText(text, candidate => `s-gw:test:${candidate.start}`);

    expect(result.findings).toHaveLength(2);
    expect(result.findings.map(f => text.slice(f.start, f.end))).toEqual([value, other]);
    expect(result.tokenizedText.includes(value)).toBe(false);
    expect(result.tokenizedText.includes(other)).toBe(false);
    expect(result.tokenizedText).toContain(`<<SGW_SECRET:${result.findings[0].handle}>>`);
  });

  it("covers self-overlapping occurrences without changing finding offsets", async () => {
    const value = "abcdefghabcdefghabcdefgh";
    const text = `🔐 ${value}abcdefgh\nTOKEN=${value}`;
    const result = await scanText(text, () => "s-gw:test:overlap");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].start).toBe(text.lastIndexOf(value));
    expect(result.findings[0].end).toBe(text.length);
    expect(result.tokenizedText.includes(value)).toBe(false);
    expect(result.tokenizedText).not.toContain("abcdefghabcdefgh");
    expect(result.warnings).toBeUndefined();
  });

  it("covers overlapping occurrences of different detected values", async () => {
    const first = "abcdefghijklmnopqrstuvwx";
    const second = "qrstuvwxyz0123456789ABCD";
    const text = `${first}${second.slice(8)}\nTOKEN=${first}\nAuthorization: Bearer ${second}`;
    const result = await scanText(text, candidate => `s-gw:test:${candidate.start}`);
    expect(result.findings).toHaveLength(2);
    expect(result.tokenizedText.includes(first)).toBe(false);
    expect(result.tokenizedText.includes(second)).toBe(false);
    expect(result.tokenizedText).not.toContain("yz0123456789ABCD");
    expect(result.warnings?.map(warning => warning.code)).toEqual(["overlapping_distinct_values"]);
  });

  it("describes nested, chained and self overlaps without storing extra material", async () => {
    const first = "abcdefghijklmnopqrstuvwx";
    const second = "qrstuvwxyz0123456789ABCD";
    const third = "6789ABCDEFGHIJKLMNOPQRST";
    const nested = first.slice(4, 20);
    const repeated = "abcdefghabcdefghabcdefgh";
    const text = `🔐 ${first}${second.slice(8)}${third.slice(8)} ${first} ${repeated}abcdefgh\nTOKEN=${first}\nTOKEN=${second}\nTOKEN=${third}\nTOKEN=${nested}\nTOKEN=${repeated}`;
    for (const persist of [false, true]) {
      const saved: string[] = [];
      const store = { addSecret: async ({ value }: { value: string }) => {
        saved.push(value);
        return { handle: `s-gw:test:${saved.length}` };
      } } as unknown as SecretStore;
      const result = await scanLocalText(store, text, { persist });
      const known = new Map(result.findings.map(f => [f.handle, text.slice(f.start, f.end)]));
      expect(result.overlapRecipes?.length).toBeGreaterThanOrEqual(2);
      if (persist) expect(saved).toHaveLength(result.findings.length);
      else expect(saved).toHaveLength(0);
      for (const value of [first, second, third, nested, repeated]) {
        expect(JSON.stringify(result)).not.toContain(value);
      }
      let restored = result.tokenizedText;
      for (const recipe of [...result.overlapRecipes!].reverse()) {
        const span = recipe.pieces.map(piece => known.get(piece.handle)!.slice(piece.start, piece.end)).join("");
        expect(span).toBe(text.slice(recipe.originalStart, recipe.originalEnd));
        restored = restored.slice(0, recipe.outputStart) + span + restored.slice(recipe.outputEnd);
      }
      for (const [handle, value] of known) restored = restored.replaceAll(`<<SGW_SECRET:${handle}>>`, value);
      expect(restored).toBe(text);
    }
  });

  it("does not add recipes to non-overlapping output", async () => {
    const value = "abcdefghijklmnopqrstuvwx";
    const result = await scanText(`TOKEN=${value} ${value}`, () => "s-gw:test:one");
    expect(result.overlapRecipes).toBeUndefined();
    expect(result.tokenizedText).toBe("TOKEN=<<SGW_SECRET:s-gw:test:one>> <<SGW_SECRET:s-gw:test:one>>");
  });

  it("uses UTF-16 positions for overlaps containing supplementary Unicode characters", async () => {
    const first = "AbCdEfGh🦋ijklmnop";
    const second = "🦋ijklmnopQRSTuvwx";
    const combined = first + second.slice("🦋ijklmnop".length);
    const text = `🌍 ${combined}\nPASSWORD=${first}\nPASSWORD=${second}`;
    const result = await scanText(text, candidate => `s-gw:test:${candidate.start}`);
    const values = new Map(result.findings.map(finding => [finding.handle, text.slice(finding.start, finding.end)]));
    const recipe = result.overlapRecipes?.find(item => item.originalStart === 3);
    expect(recipe).toBeDefined();
    expect(recipe!.pieces.map(piece => values.get(piece.handle)!.slice(piece.start, piece.end)).join("")).toBe(combined);
    expect(JSON.stringify(result)).not.toContain(first);
    expect(JSON.stringify(result)).not.toContain(second);
  });

  it("locates a generated overlap token separately from identical input text", async () => {
    const first = "abcdefghijklmnopqrstuvwx";
    const second = "qrstuvwxyz0123456789ABCD";
    const token = "<<SGW_SECRET:s-gw:test:fixed>>";
    const text = `${token} ${first}${second.slice(8)}\nTOKEN=${first}\nTOKEN=${second}`;
    const result = await scanText(text, () => "s-gw:test:fixed");
    const recipe = result.overlapRecipes![0];
    expect(result.tokenizedText.startsWith(token)).toBe(true);
    expect(recipe.outputStart).toBe(token.length + 1);
    expect(result.tokenizedText.slice(recipe.outputStart, recipe.outputEnd)).toBe(token);
  });

  it("keeps separate persisted handles and findings for separately matched repeats", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const text = `TOKEN=${value}\nTOKEN=${value}\n${value}`;
    const saved: string[] = [];
    const store = { addSecret: async ({ value: input }: { value: string }) => {
      saved.push(input);
      return { handle: `s-gw:test:${saved.length}` };
    } } as unknown as SecretStore;
    const result = await scanLocalText(store, text, { persist: true });
    expect(saved).toHaveLength(2);
    expect(result.findings.map(f => f.handle)).toEqual(["s-gw:test:1", "s-gw:test:2"]);
    expect(result.tokenizedText).toContain("<<SGW_SECRET:s-gw:test:1>>");
    expect(result.tokenizedText).toContain("<<SGW_SECRET:s-gw:test:2>>");
    expect(result.tokenizedText.includes(value)).toBe(false);
  });
  it("detects provider-specific credentials and tokenizes only the sensitive value", async () => {
    const github = secretLike("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789ABCD");
    const aws = secretLike("A", "KIA", "1234567890ABCDEF");
    const slack = secretLike("xo", "xb-", "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx");
    const dbCreds = "report_user:correct-horse-battery-staple-42";
    const text = [
      `GITHUB_TOKEN=${github}`,
      `AWS_ACCESS_KEY_ID=${aws}`,
      `SLACK_BOT_TOKEN=${slack}`,
      `DATABASE_URL=postgres://${dbCreds}@db.internal:5432/app`
    ].join("\n");

    const seen: ScanCandidate[] = [];
    const result = await scanText(text, (candidate) => {
      seen.push(candidate);
      return `s-gw:test:${candidate.ruleId}`;
    });

    expect(result.findings.map((item) => item.ruleId)).toEqual([
      "SEC-GITHUB-TOKEN",
      "SEC-AWS-ACCESS-KEY",
      "SEC-SLACK-TOKEN",
      "SEC-CONNECTION-STRING"
    ]);
    expect(result.findings.map((item) => item.provider)).toEqual(["github", "aws", "slack", "database"]);
    expect(result.findings.every((item) => item.severity === "critical")).toBe(true);
    expect(seen.every((candidate) => typeof candidate.confidence === "number")).toBe(true);

    for (const value of [github, aws, slack, dbCreds]) {
      expect(result.tokenizedText).not.toContain(value);
    }
    expect(result.tokenizedText).toContain("postgres://<<SGW_SECRET:s-gw:test:SEC-CONNECTION-STRING>>@db.internal");
  });

  it("prefers a specific provider rule over the generic assignment fallback", async () => {
    const key = secretLike("sk", "-proj-", "abcdefghijklmnopqrstuvwxyz1234567890_ABCD");
    const result = await scanText(`OPENAI_API_KEY=${key}`, (candidate) => `s-gw:test:${candidate.ruleId}`);

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].ruleId).toBe("SEC-OPENAI-PROJECT");
    expect(result.findings[0].provider).toBe("openai");
    expect(result.findings[0].type).toBe("api-token");
  });

  it("skips obvious documentation placeholders", async () => {
    const placeholder = secretLike("A", "KIA", "IOSFODNN7EXAMPLE");
    const result = await scanText(`aws_key = '${placeholder}'`, (candidate) => {
      return `s-gw:test:${candidate.ruleId}`;
    });

    expect(result.findings).toHaveLength(0);
    expect(result.tokenizedText).toContain(placeholder);
  });

  it("validates JWT structure before tokenizing", async () => {
    const jwt = [
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
      Buffer.from(JSON.stringify({ sub: "1234567890", role: "operator" })).toString("base64url"),
      secretLike("scanner", "signature", "fixture", "value", "1234567890")
    ].join(".");
    const fake = secretLike(
      "eyJnotvalidpayloadnotjson",
      ".eyJalsonotjsonpayload",
      ".badbadbadbadbadbadbad"
    );

    const result = await scanText(`${jwt}\n${fake}`, (candidate) => `s-gw:test:${candidate.ruleId}`);

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].ruleId).toBe("SEC-JWT");
    expect(result.tokenizedText).not.toContain(jwt);
    expect(result.tokenizedText).toContain(fake);
  });
});

describe("known-secret sanitization", () => {
  it("replaces overlapping credentials longest first", () => {
    const output = sanitizeKnownSecrets("secret-value secret", [
      { handle: "s-gw:credential:short", value: "secret" },
      { handle: "s-gw:credential:long", value: "secret-value" }
    ]);

    expect(output).toBe(
      "<<SGW_SECRET:s-gw:credential:long>> <<SGW_SECRET:s-gw:credential:short>>"
    );
  });
});
