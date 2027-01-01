import { readFile } from "node:fs/promises";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ISSUE_REPORT_GUIDANCE,
  IssueReportRejected,
  issueReportMarkdown,
  sanitizeIssueReport,
  type IssueReport,
  type IssueReportInput
} from "../src/issue-report.js";
import { SecretStore } from "../src/store.js";

// Built at runtime so the repo never carries a credential-shaped literal.
function joined(...parts: string[]): string {
  return parts.join("");
}

const shapes = {
  github: () => joined("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"),
  aws: () => joined("A", "KIA", "1234567890ABCDEF"),
  slack: () => joined("xo", "xb-", "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"),
  openai: () => joined("sk", "-proj-", "abcdefghijklmnopqrstuvwxyz1234567890"),
  connection: () => joined("postgres://", "report_user:", "correct-horse-battery-staple-42", "@db.internal:5432/app"),
  randomToken: () => joined("Zx9Qw8Er7Ty6", "Ui5Op4As3Df2", "Gh1Jk0LmNb")
};

function clean(overrides: Partial<IssueReportInput> = {}): IssueReportInput {
  return {
    kind: "fix",
    title: "Approval never arrives for an HTTPS request",
    whatHappened: "The HTTPS request stayed pending after the approval was granted in the console.",
    stepsToReproduce: "1. Request an HTTPS operation with an API token handle.\n2. Approve it in the console.\n3. Ask for the result.",
    expected: "The request runs once it is approved.",
    actual: "The request stays pending.",
    ...overrides
  };
}

async function rejection(input: IssueReportInput, options = {}): Promise<string[]> {
  try {
    await sanitizeIssueReport(input, options);
  } catch (error) {
    expect(error).toBeInstanceOf(IssueReportRejected);
    return (error as IssueReportRejected).problems;
  }
  throw new Error("expected the report to be rejected");
}

describe("s-gw issue sanitizer", () => {
  it("keeps a clean report exactly as written", async () => {
    const input = clean({ tried: "Restarted the console and asked again." });
    const result = await sanitizeIssueReport(input, { username: "synthuser", homeDir: "/Users/synthuser" });
    expect(result.replaced).toEqual([]);
    expect(result.report).toEqual(input);
  });

  it.each(Object.entries(shapes))("rejects a %s shaped secret and never echoes it", async (_name, make) => {
    const value = make();
    const problems = await rejection(clean({ whatHappened: `The value ${value} was printed.` }));
    expect(problems.length).toBeGreaterThan(0);
    expect(problems.join(" ")).toMatch(/whatHappened/);
    expect(problems.join(" ")).not.toContain(value);
  });

  it("rejects private key material, even a lone header", async () => {
    const label = joined("OPENSSH ", "PRIVATE ", "KEY");
    const block = [`-----BEGIN ${label}-----`, joined("synthetic", "keybody", "notreal"), `-----END ${label}-----`].join("\n");
    expect((await rejection(clean({ actual: block }))).join(" ")).toMatch(/actual contains .*private key/);
    expect((await rejection(clean({ actual: `-----BEGIN ${joined("RSA ", "PRIVATE ", "KEY")}-----` }))).join(" ")).toMatch(/private key material/);
  });

  it("masks a value that matches a stored credential", async () => {
    const stored = "plainwordsecretvalue";
    const result = await sanitizeIssueReport(clean({ tried: `Set the variable to ${stored} by hand.` }), { storedValues: [stored] });
    expect(result.report.tried).toBe("Set the variable to <credential> by hand.");
    expect(result.replaced).toEqual(["stored credential"]);
  });

  it("masks stored values with spaces, fullwidth forms, 3 characters inside a word and 300 characters", async () => {
    const long = Array.from({ length: 30 }, (_, i) => `seg${i}x`).join(" ").padEnd(300, "q");
    const result = await sanitizeIssueReport(clean({
      whatHappened: "It printed a b secret twice.",
      stepsToReproduce: "1. Type the \uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\uff58 value.",
      expected: "The word carpet stays readable.",
      tried: `Pasted ${long} once.`
    }), { storedValues: ["a b secret", "passwordx", "rpe", long, "zz"] });
    expect(result.report.whatHappened).toBe("It printed <credential> twice.");
    expect(result.report.stepsToReproduce).toBe("1. Type the <credential> value.");
    expect(result.report.expected).toBe("The word ca<credential>t stays readable.");
    expect(result.report.tried).toBe("Pasted <credential> once.");
    // values of 1 or 2 characters are a documented limit
    expect(result.report.actual).toBe(clean().actual);
  });

  it("masks exactly what a naive search over every stored value finds", async () => {
    let seed = 7;
    const rand = (n: number) => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed % n;
    };
    const word = (min: number, max: number, alphabet: string) => {
      let out = "";
      const length = min + rand(max - min + 1);
      for (let i = 0; i < length; i += 1) out += alphabet[rand(alphabet.length)];
      return out;
    };
    for (let round = 0; round < 150; round += 1) {
      const text = `Saw ${Array.from({ length: 12 }, () => word(3, 9, "ab")).join(" ")} today.`;
      const values = Array.from({ length: 1 + rand(6) }, () => word(3, 8, "ab "));
      const reach = new Array<number>(text.length + 1).fill(0);
      for (const value of values) {
        // the trimmed form and the form with its edge spaces kept
        for (const form of [value.trim(), value]) {
          if (form.length < 3) continue;
          for (let at = text.indexOf(form); at !== -1; at = text.indexOf(form, at + 1)) reach[at] = Math.max(reach[at], at + form.length);
        }
      }
      let expected = "";
      let close = 0;
      for (let i = 0; i < text.length; i += 1) {
        if (reach[i] > i && i >= close) {
          let end = reach[i];
          for (let j = i; j < end; j += 1) end = Math.max(end, reach[j]);
          expected += "<credential>";
          close = end;
        } else if (i >= close) {
          expected += text[i];
        }
      }
      const result = await sanitizeIssueReport(clean({ tried: text }), { storedValues: values });
      expect(result.report.tried, JSON.stringify({ text, values })).toBe(expected);
    }
  });

  it("matches a value that trims below 3 characters by its exact sequence, and keeps the 1 and 2 character exclusion", async () => {
    const result = await sanitizeIssueReport(clean({
      whatHappened: "Press q to quit, then q again.",
      expected: "The word quiet stays.",
      actual: "It shows x y and xy."
    }), { storedValues: [" q ", "q ", "x\u200by", " y"] });
    expect(result.report.whatHappened).toBe("Press<credential>to quit, then<credential>again.");
    expect(result.report.expected).toBe("The word quiet stays.");
    // "q " and " y" are 2 characters; "x\u200by" is "xy" once the invisible character goes
    expect(result.report.actual).toBe("It shows x y and xy.");
  });

  it("records only the placeholders s-gw wrote, not ones the agent typed", async () => {
    const result = await sanitizeIssueReport(clean({
      whatHappened: "Typed <path> by hand, then the tool read /etc/hosts and <credential> showed.",
      tried: "Used it once."
    }), { storedValues: ["qzx7kpw"] });
    const text = result.report.whatHappened;
    expect(text).toBe("Typed <path> by hand, then the tool read <path> and <credential> showed.");
    expect(result.placeholders.whatHappened).toEqual([text.lastIndexOf("<path>")]);
    expect(result.placeholders.tried).toBeUndefined();

    const masked = await sanitizeIssueReport(clean({ whatHappened: "Typed <path> after qzx7kpw and <host> too." }), { storedValues: ["qzx7kpw"] });
    expect(masked.report.whatHappened).toBe("Typed <path> after <credential> and <host> too.");
    expect(masked.placeholders.whatHappened).toEqual([masked.report.whatHappened.indexOf("<credential>")]);
  });

  it("trusts nothing in a field when the replay cannot tell typed placeholders apart", async () => {
    // the username pass rewrites the letters inside a typed <path>, so provenance is unclear
    const result = await sanitizeIssueReport(clean({ whatHappened: "Typed <path> and read /etc/hosts." }), { username: "path" });
    expect(result.placeholders.whatHappened).toBeUndefined();
  });

  it("matches a fullwidth stored value against plain text", async () => {
    const result = await sanitizeIssueReport(clean({ tried: "Typed passwordx again." }), { storedValues: ["\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\uff58"] });
    expect(result.report.tried).toBe("Typed <credential> again.");
  });

  it("refuses oversized fields before any credential comparison and stays fast at the caps", async () => {
    let touched = 0;
    const values = new Proxy([] as string[], { get(target, key, receiver) { touched += 1; return Reflect.get(target, key, receiver); } });
    const oversized = await rejection(clean({ whatHappened: "ab ".repeat(7000) }), { storedValues: values });
    expect(oversized.join(" ")).toMatch(/whatHappened is longer than 2000/);
    expect(touched).toBe(0);

    const stored = Array.from({ length: 400 }, (_, i) => `v${i}-${"k".repeat(i % 300)}`);
    const full = (cap: number) => `${"word ".repeat(cap).slice(0, cap - 1)}z`;
    const started = performance.now();
    await sanitizeIssueReport(clean({
      title: full(120), whatHappened: full(2000), stepsToReproduce: full(2000), expected: full(1000), actual: full(1000), tried: full(1000)
    }), { storedValues: stored });
    expect(performance.now() - started).toBeLessThan(1500);

    // overlapping values on repetitive text used to cost seconds; one pass keeps it linear
    const runs = Array.from({ length: 2000 }, (_, i) => "a".repeat(i + 3));
    const same = (cap: number) => "a".repeat(cap);
    const adversarial = performance.now();
    await rejection(clean({
      title: same(120), whatHappened: same(2000), stepsToReproduce: same(2000), expected: same(1000), actual: same(1000), tried: same(1000)
    }), { storedValues: runs }).catch(() => undefined);
    expect(performance.now() - adversarial).toBeLessThan(1500);
  });

  it("rejects fenced code blocks and multi-line code", async () => {
    const fenced = "It failed here:\n```\nnpm run build\n```";
    expect((await rejection(clean({ whatHappened: fenced }))).join(" ")).toMatch(/fenced code block/);
    const tilde = "~~~\nsomething\n~~~";
    expect((await rejection(clean({ whatHappened: tilde }))).join(" ")).toMatch(/fenced code block/);
    const code = "The wrapper does this:\nconst token = readToken();\nif (token) {\nsend(token);\n}";
    expect((await rejection(clean({ stepsToReproduce: code }))).join(" ")).toMatch(/stepsToReproduce looks like it contains code/);
  });

  it("allows a one-line error but rejects a stack trace", async () => {
    const oneLine = "Error: request timed out";
    await expect(sanitizeIssueReport(clean({ actual: oneLine }))).resolves.toBeTruthy();
    const shortTrace = "Error: request timed out\n    at run (cli.js:10:5)";
    await expect(sanitizeIssueReport(clean({ actual: shortTrace }))).resolves.toBeTruthy();
    const trace = ["Error: request timed out", "    at run (cli.js:10:5)", "    at main (cli.js:20:3)", "    at start (cli.js:30:1)"].join("\n");
    expect((await rejection(clean({ actual: trace }))).join(" ")).toMatch(/stack trace/);
    const python = ["Traceback (most recent call last):", '  File "tool.py", line 3, in <module>', '  File "tool.py", line 9, in run'].join("\n");
    expect((await rejection(clean({ actual: python }))).join(" ")).toMatch(/stack trace/);
  });

  it("replaces emails, paths, usernames, IPs, hostnames, URLs and handle IDs", async () => {
    const result = await sanitizeIssueReport(clean({
      title: `Push fails for ${["s-gw", "api-" + "token", joined("AbCd", "Ef12", "3456")].join(":")}`,
      whatHappened: [
        "Mail synth.person@example.org or ping @someone about it.",
        "The store at /Users/synthuser/.s-gw/store.json and C:\\Users\\synthuser\\AppData were touched.",
        `Also /home/otheruser/work and the token <<SGW_SECRET:${["s-gw", "credential", "Zz9"].join(":")}>> showed up.`,
        "It connected to build-01.corp.internal and api.github.com at 10.20.30.40:8443 and fe80::1.",
        "The page was https://console.example.com/path?query=1, then ssh://host.example.net/repo."
      ].join("\n"),
      actual: "synthuser saw nothing."
    }), { username: "synthuser", homeDir: "/Users/synthuser" });

    const text = JSON.stringify(result.report);
    for (const leaked of ["synth.person", "example.org", "someone", "synthuser", "otheruser", "build-01", "github.com",
      "10.20.30.40", "fe80", "console.example.com", "query=1", "AbCdEf123456", "Zz9"]) {
      expect(text).not.toContain(leaked);
    }
    expect(result.report.title).toBe("Push fails for <handle>");
    expect(result.report.whatHappened).toContain("Mail <email> or ping <user> about it.");
    expect(result.report.whatHappened).toContain("The store at <path> and <path> were touched.");
    expect(result.report.whatHappened).toContain("Also <path> and the token <handle> showed up.");
    expect(result.report.whatHappened).toContain("connected to <host> and <host> at <ip> and <ip>.");
    expect(result.report.whatHappened).toContain("The page was https://<url>, then ssh://<url>.");
    expect(result.report.actual).toBe("<user> saw nothing.");
    expect(result.replaced).toEqual(["email", "handle", "hostname", "ip address", "mention", "path", "url", "username"]);
  });

  it("leaves file names, versions and package names alone", async () => {
    const input = clean({ whatHappened: "After updating to 0.2.1 the README.md and package.json in Node.js, e.g. the s-gw.app bundle and @s-gw/s-gw, changed." });
    const result = await sanitizeIssueReport(input);
    expect(result.report.whatHappened).toBe(input.whatHappened);
  });

  it("caps field lengths and requires the core fields", async () => {
    const long = "word ".repeat(500);
    expect((await rejection(clean({ title: "t".repeat(121) }))).join(" ")).toMatch(/title is longer than 120/);
    expect((await rejection(clean({ whatHappened: long }))).join(" ")).toMatch(/whatHappened is longer than 2000/);
    expect((await rejection(clean({ title: "one\ntwo" }))).join(" ")).toMatch(/title must be one line/);
    expect((await rejection(clean({ kind: "question" }))).join(" ")).toMatch(/kind must be fix or feature/);
    expect((await rejection(clean({ expected: "  " }))).join(" ")).toMatch(/expected is required/);
  });

  it("renders plain Markdown without anything s-gw did not add", async () => {
    const { report } = await sanitizeIssueReport(clean({ kind: "feature" }));
    const markdown = issueReportMarkdown({
      ...report,
      id: "rpt_test",
      status: "open",
      agentName: "Codex",
      sgwVersion: "0.0.0",
      osFamily: "Linux",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      lastReportedAt: "2026-01-02T00:00:00.000Z",
      repeatCount: 3
    });
    expect(markdown).toContain("## Feature request\n\n### Title\n\n```\nApproval never arrives for an HTTPS request\n```");
    expect(markdown).toContain("### What is missing");
    expect(markdown).toContain("### Environment\n\n```\ns-gw version: 0.0.0\nOS: Linux\nAgent: Codex");
    expect(markdown).toContain("Seen 3 times");
    expect(markdown).not.toContain("rpt_test");
    const fenced = issueReportMarkdown({
      ...report,
      title: "**Calls** to <host> fail #12",
      actual: "It went to https://<url> instead, ask @maintainer.",
      id: "rpt_test",
      status: "open",
      agentName: "Codex",
      sgwVersion: "0.0.0",
      osFamily: "Linux",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      lastReportedAt: "2026-01-01T00:00:00.000Z",
      repeatCount: 1
    });
    expect(fenced).toContain("### Title\n\n```\n**Calls** to <host> fail #12\n```");
    expect(fenced).toContain("### Actual\n\n```\nIt went to https://<url> instead, ask @maintainer.\n```");
    // outside the fences there is only what s-gw wrote
    expect(fenced.replace(/```[\s\S]*?```/g, "").match(/^.+$/gm)).toEqual([
      "## Feature request", "### Title", "### What is missing", "### Steps to reproduce", "### Expected", "### Actual", "### Environment"
    ]);
  });
});

describe("s-gw issue guidance", () => {
  it("uses the same paragraph in the skill and the README", async () => {
    const root = process.cwd();
    const skill = await readFile(path.join(root, "skills", "s-gw", "SKILL.md"), "utf8");
    const readme = await readFile(path.join(root, "README.md"), "utf8");
    expect(skill).toContain(ISSUE_REPORT_GUIDANCE);
    expect(readme.replace(/\n> /g, " ")).toContain(ISSUE_REPORT_GUIDANCE);
  });
});

describe("s-gw issues in the store", () => {
  let home = "";
  let oldEnv: NodeJS.ProcessEnv;

  beforeEach(async () => {
    oldEnv = { ...process.env };
    home = await mkdtemp(path.join(os.tmpdir(), "sgw-report-store-"));
    process.env.SGW_HOME = home;
    process.env.SGW_RECOVERY_HOME = `${home}-recovery`;
    process.env.SGW_MASTER_PASSPHRASE = "report store passphrase";
    process.env.SGW_DISABLE_KEYCHAIN = "1";
    process.env.SGW_SECRET_BACKEND = "local";
  });

  afterEach(async () => {
    process.env = oldEnv;
    await rm(home, { recursive: true, force: true });
    await rm(`${home}-recovery`, { recursive: true, force: true });
  });

  it("stores only the report fields plus version, OS, agent and time", async () => {
    const store = new SecretStore(home);
    const result = await store.fileIssueReport(clean(), { agentName: "Codex" });
    expect(result.merged).toBe(false);
    expect(Object.keys(result.report).sort()).toEqual([
      "actual", "agentName", "createdAt", "expected", "id", "kind", "lastReportedAt", "osFamily", "repeatCount",
      "sgwVersion", "status", "stepsToReproduce", "title", "updatedAt", "whatHappened"
    ]);
    expect(result.report.status).toBe("open");
    expect(result.report.agentName).toBe("Codex");

    const raw = JSON.parse(await readFile(path.join(home, "store.json"), "utf8"));
    expect(raw.issueReports).toHaveLength(1);
    expect(raw.audit.some((event: { type: string }) => event.type === "issue_report.filed")).toBe(true);
  });

  it("merges the same content from the same agent as a repeat", async () => {
    const store = new SecretStore(home);
    const first = await store.fileIssueReport(clean(), { agentName: "Codex" });
    const again = await store.fileIssueReport(clean({ title: "  approval NEVER arrives for an https request " }), { agentName: "Codex" });
    expect(again.merged).toBe(true);
    expect(again.report.id).toBe(first.report.id);
    expect(again.report.repeatCount).toBe(2);

    const other = await store.fileIssueReport(clean(), { agentName: "Claude Code" });
    expect(other.merged).toBe(false);

    await store.setIssueReportStatus(first.report.id, "submitted");
    const afterFiled = await store.fileIssueReport(clean(), { agentName: "Codex" });
    expect(afterFiled.merged).toBe(false);
    expect(await store.listIssueReports()).toHaveLength(3);
    expect(await store.listIssueReports("submitted")).toHaveLength(1);
  });

  it("masks stored credential values, short ones and ones inside longer words", async () => {
    const store = new SecretStore(home);
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    await store.addSecret({ name: "long", type: "password", value: "storedvaluewithoutanyshape", policy });
    await store.addSecret({ name: "seven", type: "password", value: "qzx7kpw", policy });
    await store.addSecret({ name: "ten", type: "password", value: "mvq4trzk2p", policy });
    await store.addSecret({ name: "four", type: "password", value: "zq4v", policy });
    const filed = await store.fileIssueReport(clean({
      tried: "Exported the storedvaluewithoutanyshape value, typed qzx7kpw, used build-mvq4trzk2p-final and pin zq4v."
    }), { agentName: "Codex" });
    expect(filed.report.tried).toBe("Exported the <credential> value, typed <credential>, used build-<credential>-final and pin <credential>.");
    expect(filed.replaced).toContain("stored credential");
    expect(filed.report.credentialCheck).toBeUndefined();
  });

  it("masks a whole stored value whatever whitespace or accents sit at its edges", async () => {
    const store = new SecretStore(home);
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    // the field is trimmed and loses trailing spaces; the stored values keep theirs
    await store.addSecret({ name: "trailing", type: "password", value: "tr41lsecret   ", policy });
    await store.addSecret({ name: "leading", type: "password", value: "\t  ld9zkqv", policy });
    await store.addSecret({ name: "lines", type: "password", value: "ab7c  \r\n\r\n\r\nzq8d", policy });
    // a combining mark composes with the character before it once the report is normalized
    await store.addSecret({ name: "combining", type: "password", value: "\u0301kq5vw", policy });
    await store.addSecret({ name: "composed", type: "password", value: "rz6pe", policy });
    const filed = await store.fileIssueReport(clean({
      whatHappened: "It printed tr41lsecret",
      stepsToReproduce: "1. Paste ld9zkqv.\n2. Paste ab7c\n\nzq8d below.",
      expected: "Then xe\u0301kq5vw shows.",
      actual: "Then rz6pe\u0301 shows."
    }), { agentName: "Codex" });
    const text = JSON.stringify(filed.report);
    for (const piece of ["tr41l", "ld9zk", "ab7c", "zq8d", "kq5vw", "rz6p"]) expect(text).not.toContain(piece);
    expect(filed.report.whatHappened).toBe("It printed <credential>");
    expect(filed.report.stepsToReproduce).toBe("1. Paste <credential>.\n2. Paste <credential> below.");
    expect(filed.report.expected).toBe("Then x<credential> shows.");
    expect(filed.report.actual).toBe("Then <credential> shows.");
  });

  it("gives a placeholder the agent typed no shelter, and trusts only the ones s-gw wrote", async () => {
    const store = new SecretStore(home);
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    await store.addSecret({ name: "tail", type: "password", value: "path>zq7w", policy });
    await store.addSecret({ name: "inside", type: "password", value: "entia", policy });
    await store.addSecret({ name: "plain", type: "password", value: "qzx7kpw", policy });
    const filed = await store.fileIssueReport(clean({
      whatHappened: "See <path>zq7w and the typed <credential> marker.",
      tried: "Typed qzx7kpw once."
    }), { agentName: "Codex" });
    expect(filed.report.whatHappened).toBe("See <<credential> and the typed <cred<credential>l> marker.");
    expect(filed.report.tried).toBe("Typed <credential> once.");
    // the saved record holds s-gw's own <credential>, which contains "entia"; submit must not trip on it
    const submission = await store.prepareIssueSubmission(filed.report.id);
    expect(submission.body).toContain("Typed <credential> once.");
    expect(submission.body).not.toContain("zq7w");
  });

  it("checks placeholders typed into an issue filed while locked once it is submitted", async () => {
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    const unlocked = new SecretStore(home);
    // both occur only inside placeholder spellings: "ial>" in <credential>, "le>" in <handle>
    await unlocked.addSecret({ name: "inside", type: "password", value: "ial>", policy });
    await unlocked.addSecret({ name: "handle", type: "password", value: "le>", policy });
    const handleId = ["s-gw", "api-" + "token", joined("AbCd", "Ef12", "3456")].join(":");

    const passphrase = process.env.SGW_MASTER_PASSPHRASE;
    delete process.env.SGW_MASTER_PASSPHRASE;
    const locked = new SecretStore(home);
    const typed = await locked.fileIssueReport(clean({ whatHappened: `Typed <credential> and <handle> by hand, then used ${handleId}.` }), { agentName: "Codex" });
    const own = await locked.fileIssueReport(clean({ title: "Handle shown in output", whatHappened: `The tool printed ${handleId} twice.` }), { agentName: "Codex" });
    expect(typed.report.credentialCheck).toBe("pending");
    expect(own.report.credentialCheck).toBe("pending");
    expect(typed.report.whatHappened).toBe("Typed <credential> and <handle> by hand, then used <handle>.");
    await expect(locked.prepareIssueSubmission(typed.report.id)).rejects.toThrow(/Unlock s-gw first/);

    process.env.SGW_MASTER_PASSPHRASE = passphrase;
    const store = new SecretStore(home);
    // the typed markers hold stored values, so the deferred comparison refuses the issue
    await expect(store.prepareIssueSubmission(typed.report.id)).rejects.toThrow(/stored credential/);
    await expect(store.markIssueOpened(typed.report.id)).rejects.toThrow(/stored credential/);
    // the <handle> s-gw wrote itself is still trusted
    const submission = await store.prepareIssueSubmission(own.report.id);
    expect(submission.body).toContain("The tool printed <handle> twice.");
  });

  it("trusts no placeholder in an issue whose saved text or offsets were changed after filing", async () => {
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    const store = new SecretStore(home);
    await store.addSecret({ name: "inside", type: "password", value: "ial>", policy });
    await store.addSecret({ name: "host", type: "password", value: "ost>", policy });
    const handleId = ["s-gw", "api-" + "token", joined("AbCd", "Ef12", "3456")].join(":");
    type Mutable = { mutate: (fn: (data: { issueReports?: IssueReport[] }) => void) => Promise<void> };
    const edit = (id: string, fn: (item: IssueReport) => void) => (store as unknown as Mutable).mutate((data) => {
      fn(data.issueReports!.find((item) => item.id === id)!);
    });

    const genuine = await store.fileIssueReport(clean({ title: "Handle shown", whatHappened: `The tool printed ${handleId} once.` }), { agentName: "Codex" });
    expect(genuine.report.sgwPlaceholderDigest).toMatch(/^[0-9a-f]{64}$/);
    await expect(store.prepareIssueSubmission(genuine.report.id)).resolves.toBeTruthy();

    // a forged offset pointing at a typed placeholder, digest left as it was
    const passphrase = process.env.SGW_MASTER_PASSPHRASE;
    delete process.env.SGW_MASTER_PASSPHRASE;
    const typed = await new SecretStore(home).fileIssueReport(clean({ title: "Typed marker", whatHappened: `Typed <credential> and used ${handleId}.` }), { agentName: "Codex" });
    process.env.SGW_MASTER_PASSPHRASE = passphrase;
    await edit(typed.report.id, (item) => {
      item.sgwPlaceholders = { whatHappened: [item.whatHappened.indexOf("<credential>"), item.whatHappened.indexOf("<handle>")] };
    });
    await expect(store.prepareIssueSubmission(typed.report.id)).rejects.toThrow(/stored credential/);

    // a different placeholder written where s-gw's own one was
    await edit(genuine.report.id, (item) => {
      item.whatHappened = item.whatHappened.replace("<handle>", "<host>");
    });
    await expect(store.prepareIssueSubmission(genuine.report.id)).rejects.toThrow(/stored credential/);

    // the original text back makes the digest match again
    await edit(genuine.report.id, (item) => {
      item.whatHappened = item.whatHappened.replace("<host>", "<handle>");
    });
    await expect(store.prepareIssueSubmission(genuine.report.id)).resolves.toBeTruthy();

    // a record with offsets but no digest trusts nothing either
    await edit(genuine.report.id, (item) => {
      item.whatHappened = item.whatHappened.replace("<handle>", "<host>");
      delete item.sgwPlaceholderDigest;
    });
    await expect(store.prepareIssueSubmission(genuine.report.id)).rejects.toThrow(/stored credential/);
  });

  describe("issues saved without placeholder provenance", () => {
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    const handleId = () => ["s-gw", "api-" + "token", joined("AbCd", "Ef12", "3456")].join(":");
    type Mutable = { mutate: (fn: (data: { issueReports?: IssueReport[] }) => void) => Promise<void> };
    const edit = (store: SecretStore, id: string, fn: (item: IssueReport) => void) => (store as unknown as Mutable).mutate((data) => {
      fn(data.issueReports!.find((item) => item.id === id)!);
    });
    // the shapes a record could have before the digest, or before offsets were recorded at all
    const older: Array<[string, (item: IssueReport) => void]> = [
      ["offsets without a digest", (item) => { delete item.sgwPlaceholderDigest; }],
      ["neither field", (item) => { delete item.sgwPlaceholderDigest; delete item.sgwPlaceholders; }],
      ["a digest without offsets", (item) => { delete item.sgwPlaceholders; }]
    ];

    for (const [label, strip] of older) {
      it(`recovers a generated placeholder with ${label} through re-check`, async () => {
        const store = new SecretStore(home);
        // "le>" only occurs inside the <handle> placeholder s-gw writes
        await store.addSecret({ name: "inside", type: "password", value: "le>", policy });
        await store.addSecret({ name: "short", type: "password", value: "zk", policy });
        const filed = await store.fileIssueReport(clean({ whatHappened: `The tool printed ${handleId()} after zk.` }), { agentName: "Codex" });
        await edit(store, filed.report.id, strip);

        // without provenance nothing in the record is trusted, so submit refuses
        await expect(store.prepareIssueSubmission(filed.report.id)).rejects.toThrow(/stored credential/);

        const rechecked = await store.recheckIssueReport(filed.report.id);
        expect(rechecked.report.id).toBe(filed.report.id);
        expect(rechecked.report.whatHappened).toBe("The tool printed <hand<credential> after zk.");
        expect(rechecked.report.sgwPlaceholderDigest).toMatch(/^[0-9a-f]{64}$/);
        const submission = await store.prepareIssueSubmission(filed.report.id);
        expect(submission.body).toContain("The tool printed <hand<credential> after zk.");
        expect(submission.body).not.toContain("le>");
      });
    }

    it("never trusts a typed placeholder from an issue filed while locked, before or after re-check", async () => {
      const unlocked = new SecretStore(home);
      await unlocked.addSecret({ name: "inside", type: "password", value: "ial>", policy });
      const passphrase = process.env.SGW_MASTER_PASSPHRASE;
      delete process.env.SGW_MASTER_PASSPHRASE;
      const locked = new SecretStore(home);
      const filed = await locked.fileIssueReport(clean({ whatHappened: "Typed <credential> by hand." }), { agentName: "Codex" });
      expect(filed.report.credentialCheck).toBe("pending");
      await edit(locked, filed.report.id, (item) => { delete item.sgwPlaceholderDigest; delete item.sgwPlaceholders; });
      await expect(locked.recheckIssueReport(filed.report.id)).rejects.toThrow(/Unlock s-gw first/);

      process.env.SGW_MASTER_PASSPHRASE = passphrase;
      const store = new SecretStore(home);
      await expect(store.prepareIssueSubmission(filed.report.id)).rejects.toThrow(/stored credential/);
      const rechecked = await store.recheckIssueReport(filed.report.id);
      expect(rechecked.report.whatHappened).toBe("Typed <credent<credential> by hand.");
      expect(rechecked.report.credentialCheck).toBeUndefined();
      // the only "ial>" left is inside the <credential> s-gw wrote itself
      const submission = await store.prepareIssueSubmission(filed.report.id);
      expect(submission.body).toContain("Typed <credent<credential> by hand.");
      expect(submission.body.split("ial>").length - 1).toBe(1);
      // the typed text left over is still not trusted on a later submit
      await store.addSecret({ name: "later", type: "password", value: "dent", policy });
      await expect(store.prepareIssueSubmission(filed.report.id)).rejects.toThrow(/stored credential/);
    });

    it("refuses re-check when a stored value cannot be read, and keeps clean older issues submittable", async () => {
      const store = new SecretStore(home);
      const clean1 = await store.fileIssueReport(clean(), { agentName: "Codex" });
      await edit(store, clean1.report.id, (item) => { delete item.sgwPlaceholderDigest; delete item.sgwPlaceholders; });
      await expect(store.prepareIssueSubmission(clean1.report.id)).resolves.toBeTruthy();

      const acquire = vi.spyOn(store as unknown as { issueGuardSecretValues: () => Promise<unknown> }, "issueGuardSecretValues");
      acquire.mockResolvedValue({ unavailable: "unreadable" });
      await expect(store.recheckIssueReport(clean1.report.id)).rejects.toThrow(/could not read every stored credential/);
      acquire.mockRestore();
      const again = await store.recheckIssueReport(clean1.report.id);
      expect(again.report.whatHappened).toBe(clean().whatHappened);
      expect(again.replaced).toEqual([]);
    });

    // the edit lands after re-check read the record and before it writes
    const interleaved = (store: SecretStore, fn: () => Promise<void>) => {
      const target = store as unknown as { issueGuardOptions: () => Promise<unknown> };
      const original = target.issueGuardOptions.bind(store);
      return vi.spyOn(target, "issueGuardOptions").mockImplementationOnce(async () => {
        await fn();
        return original();
      });
    };

    const concurrentEdits: Array<[string, (item: IssueReport) => void]> = [
      ["a case-only edit", (item) => { item.actual = item.actual.toUpperCase(); }],
      ["a whitespace-only edit", (item) => { item.actual = item.actual.replace(" ", "  "); }],
      ["a new line in place of a space", (item) => { item.stepsToReproduce = item.stepsToReproduce.replace(" ", "\n"); }],
      ["a kind change", (item) => { item.kind = item.kind === "fix" ? "feature" : "fix"; }],
      ["a removed optional field", (item) => { delete item.tried; }]
    ];
    for (const [label, change] of concurrentEdits) {
      it(`refuses re-check and keeps ${label} made while it ran`, async () => {
        const store = new SecretStore(home);
        const filed = await store.fileIssueReport(clean({ tried: "Restarted it once." }), { agentName: "Codex" });
        let edited: IssueReport | undefined;
        interleaved(store, async () => {
          await edit(store, filed.report.id, change);
          edited = structuredClone(await store.getIssueReport(filed.report.id));
        });
        await expect(store.recheckIssueReport(filed.report.id)).rejects.toThrow(/changed while it was being re-checked/);
        expect(await store.getIssueReport(filed.report.id)).toEqual(edited);
      });
    }

    it("re-checks when only status or link changed while it ran", async () => {
      const store = new SecretStore(home);
      await store.addSecret({ name: "inside", type: "password", value: "le>", policy });
      const filed = await store.fileIssueReport(clean({ whatHappened: `The tool printed ${handleId()} once.` }), { agentName: "Codex" });
      await edit(store, filed.report.id, (item) => { delete item.sgwPlaceholderDigest; });
      interleaved(store, async () => {
        await store.setIssueReportStatus(filed.report.id, "done");
      });
      const rechecked = await store.recheckIssueReport(filed.report.id);
      expect(rechecked.report.status).toBe("done");
      expect(rechecked.report.whatHappened).toBe("The tool printed <hand<credential> once.");
      await expect(store.prepareIssueSubmission(filed.report.id)).resolves.toBeTruthy();
    });

    it("refuses re-check like filing when a stored value spans two saved fields", async () => {
      const store = new SecretStore(home);
      const filed = await store.fileIssueReport(clean({ expected: "The request runs pkw", actual: "qzt stays pending." }), { agentName: "Codex" });
      await store.addSecret({ name: "split", type: "password", value: "pkwqzt", policy });
      await expect(store.recheckIssueReport(filed.report.id)).rejects.toThrow(/fields read together contains a value that matches a credential/);
      expect((await store.getIssueReport(filed.report.id)).expected).toBe("The request runs pkw");
    });
  });

  it("masks a stored value that trims below 3 characters wherever its exact sequence appears", async () => {
    const store = new SecretStore(home);
    const policy = { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] };
    await store.addSecret({ name: "spaced", type: "password", value: " q ", policy });
    await store.addSecret({ name: "short", type: "password", value: "zk", policy });
    const filed = await store.fileIssueReport(clean({ whatHappened: "Press q to quit, then zk to retry." }), { agentName: "Codex" });
    expect(filed.report.whatHappened).toBe("Press<credential>to quit, then zk to retry.");
    const submission = await store.prepareIssueSubmission(filed.report.id);
    expect(submission.body).not.toContain(" q ");
    expect(submission.body).toContain("then zk to retry");
  });

  it("submits a report whose line is only a masked detail", async () => {
    const store = new SecretStore(home);
    const filed = await store.fileIssueReport(clean({
      whatHappened: "It failed to reach:\nserver.internal",
      stepsToReproduce: "1. 10.1.2.3\n2. Retry the request."
    }), { agentName: "Codex" });
    expect(filed.report.whatHappened).toBe("It failed to reach:\n<host>");
    const submission = await store.prepareIssueSubmission(filed.report.id);
    expect(submission.body).toContain("It failed to reach:\n<host>");
    expect(submission.body).toContain("1. <ip>");
  });

  it("refuses oversized input before reading any stored value", async () => {
    const store = new SecretStore(home);
    const acquire = vi.spyOn(store as unknown as { issueGuardSecretValues: () => Promise<unknown> }, "issueGuardSecretValues");
    await expect(store.fileIssueReport(clean({ whatHappened: "x".repeat(20_000) }), { agentName: "Codex" }))
      .rejects.toThrow(/whatHappened is longer than 2000/);
    // normalization can grow text (NFKC), so the normalized form is capped too
    await expect(store.fileIssueReport(clean({ title: "\ufdfa".repeat(100) }), { agentName: "Codex" }))
      .rejects.toThrow(/title is longer than 120/);
    expect(acquire).not.toHaveBeenCalled();
  });

  it("files while locked or unreadable as not yet checked, and refuses submit with the reason", async () => {
    const store = new SecretStore(home);
    const acquire = vi.spyOn(store as unknown as { issueGuardSecretValues: () => Promise<unknown> }, "issueGuardSecretValues");
    acquire.mockResolvedValue({ unavailable: "unreadable" });
    const { report } = await store.fileIssueReport(clean(), { agentName: "Codex" });
    expect(report.credentialCheck).toBe("pending");
    await expect(store.prepareIssueSubmission(report.id)).rejects.toThrow(/could not read every stored credential/);
    acquire.mockResolvedValue({ unavailable: "locked" });
    await expect(store.prepareIssueSubmission(report.id)).rejects.toThrow(/Unlock s-gw first/);
    acquire.mockRestore();
    await expect(store.prepareIssueSubmission(report.id)).resolves.toBeTruthy();
  });

  it("refuses a stored value split across two fields", async () => {
    const store = new SecretStore(home);
    await store.addSecret({ name: "split", type: "password", value: "pkwqzt", policy: { injectEnv: "SYNTH_VALUE", allowedCommands: [process.execPath] } });
    await expect(store.fileIssueReport(clean({ expected: "The request runs pkw", actual: "qzt stays pending." }), { agentName: "Codex" }))
      .rejects.toThrow(/fields read together contains a value that matches a credential stored in s-gw/);
  });

  it("keeps a different report under the same title as its own issue", async () => {
    const store = new SecretStore(home);
    const first = await store.fileIssueReport(clean(), { agentName: "Codex" });
    const second = await store.fileIssueReport(clean({ whatHappened: "A different problem with the same title." }), { agentName: "Codex" });
    expect(second.merged).toBe(false);
    expect(second.report.id).not.toBe(first.report.id);
    expect(second.report.whatHappened).toBe("A different problem with the same title.");
  });

  it("merges by content as well as title and caps repeat audit events", async () => {
    const store = new SecretStore(home);
    const first = await store.fileIssueReport(clean(), { agentName: "Codex" });
    const sameContent = await store.fileIssueReport(clean({ title: "A different title for the same problem" }), { agentName: "Codex" });
    expect(sameContent.merged).toBe(true);
    expect(sameContent.report.id).toBe(first.report.id);
    for (let i = 0; i < 5; i += 1) await store.fileIssueReport(clean(), { agentName: "Codex" });
    expect((await store.getIssueReport(first.report.id)).repeatCount).toBe(7);
    const raw = JSON.parse(await readFile(path.join(home, "store.json"), "utf8"));
    expect(raw.audit.filter((event: { type: string }) => event.type === "issue_report.repeated")).toHaveLength(1);
  });

  it("limits each agent to 20 new issues a day", async () => {
    const store = new SecretStore(home);
    for (let i = 0; i < 20; i += 1) {
      await store.fileIssueReport(clean({ title: `Problem number ${i}`, whatHappened: `Distinct problem ${i} with approvals.` }), { agentName: "Codex" });
    }
    await expect(store.fileIssueReport(clean({ title: "One more", whatHappened: "Yet another distinct problem." }), { agentName: "Codex" }))
      .rejects.toThrow(/already filed 20 new issues in the last day/);
    expect((await store.fileIssueReport(clean({ title: "One more", whatHappened: "Yet another distinct problem." }), { agentName: "Claude Code" })).merged).toBe(false);
  }, 60_000);

  it("refuses new issues when the list is full instead of dropping open ones, and counts the overflow", async () => {
    const store = new SecretStore(home);
    const agents = Array.from({ length: 26 }, (_, i) => `Agent${String.fromCharCode(65 + i)}`);
    let filed = 0;
    for (const agentName of agents) {
      for (let i = 0; i < 20 && filed < 500; i += 1, filed += 1) {
        await store.fileIssueReport(clean({ title: `Problem ${filed}`, whatHappened: `Distinct problem ${filed} with approvals.` }), { agentName });
      }
    }
    const oldest = (await store.listIssueReports()).at(-1)!;
    await expect(store.fileIssueReport(clean({ title: "Overflow", whatHappened: "This one does not fit." }), { agentName: "Late agent" }))
      .rejects.toThrow(/issue list is full \(500\)/);
    expect((await store.listIssueReports()).length).toBe(500);
    expect((await store.getIssueReport(oldest.id)).status).toBe("open");
    expect((await store.issueSummary()).overflow.refused).toBe(1);

    // closed issues make room; open ones never do
    await store.setIssueReportStatus(oldest.id, "dismissed");
    const fits = await store.fileIssueReport(clean({ title: "Overflow", whatHappened: "This one does not fit." }), { agentName: "Late agent" });
    expect(fits.merged).toBe(false);
    await expect(store.getIssueReport(oldest.id)).rejects.toThrow(/Unknown issue/);
  }, 240_000);

  it("marks an issue filed while the store is locked as not yet checked", async () => {
    delete process.env.SGW_MASTER_PASSPHRASE;
    const store = new SecretStore(home);
    const { report } = await store.fileIssueReport(clean(), { agentName: "Codex" });
    expect(report.credentialCheck).toBe("pending");
    await expect(store.prepareIssueSubmission(report.id)).rejects.toThrow(/Unlock s-gw first/);
    await expect(store.markIssueOpened(report.id)).rejects.toThrow(/Unlock s-gw first/);
  });

  it("validates the status and the id", async () => {
    const store = new SecretStore(home);
    const { report } = await store.fileIssueReport(clean(), { agentName: "Codex" });
    await expect(store.setIssueReportStatus(report.id, "closed" as never)).rejects.toThrow(/must be one of/);
    await expect(store.getIssueReport("rpt_missing")).rejects.toThrow(/Unknown issue/);
    expect((await store.setIssueReportStatus(report.id, "dismissed")).status).toBe("dismissed");
  });
});
