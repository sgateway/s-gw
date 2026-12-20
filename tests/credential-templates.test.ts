import { describe, expect, it } from "vitest";
import {
  addField,
  buildSavePlan,
  changeFieldKind,
  credentialTemplates,
  detectCredential,
  draftFromPaste,
  draftFromTemplate,
  draftProblems,
  isSecretKind,
  moveField,
  removeField,
  splitFields,
  updateField,
  withLink,
  type CredentialDraft,
  type TemplateId
} from "../src/console-ui/src/lib/credential-templates.js";

// Fake values are assembled at runtime so no literal in this file looks like a real key.
const join = (...parts: string[]) => parts.join("");
const fakeAwsId = join("AK", "IA", "Z".repeat(16));
const fakeAwsTempId = join("AS", "IA", "Y".repeat(16));
const fakeAwsSecret = join("synthetic", "/".repeat(1), "X".repeat(30));
const fakeGithub = join("gh", "p_", "a".repeat(36));
const fakeGithubPat = join("github", "_pat_", "b".repeat(40));
const fakeAnthropic = join("sk", "-ant-", "c".repeat(40));
const fakeOpenAi = join("sk", "-proj-", "d".repeat(40));
const fakeSlackBot = join("xo", "xb-", "1234567890-", "e".repeat(20));
const fakeSlackUser = join("xo", "xp-", "1234567890-", "f".repeat(20));
const fakePem = (kind: string) => [
  join("-----BEGIN ", kind, "PRIVATE KEY-----"),
  "c3ludGhldGljLW5vdC1hLXJlYWwta2V5",
  join("-----END ", kind, "PRIVATE KEY-----")
].join("\n");

function fill(draft: CredentialDraft, values: Record<string, string>): CredentialDraft {
  return {
    ...draft,
    fields: draft.fields.map((field) => (field.key && values[field.key] !== undefined ? { ...field, value: values[field.key]! } : field))
  };
}

describe("paste detection", () => {
  it.each([
    { value: fakeGithub, template: "github", provider: "github", env: { token: "GITHUB_TOKEN" } },
    { value: fakeGithubPat, template: "github", provider: "github", env: { token: "GITHUB_TOKEN" } },
    { value: fakeAnthropic, template: "ai", provider: "anthropic", env: { apiKey: "ANTHROPIC_API_KEY" } },
    { value: fakeOpenAi, template: "ai", provider: "openai", env: { apiKey: "OPENAI_API_KEY" } },
    { value: fakeSlackBot, template: "api-token", provider: "slack", env: { token: "SLACK_BOT_TOKEN" } },
    { value: fakeSlackUser, template: "api-token", provider: "slack", env: { token: "SLACK_USER_TOKEN" } }
  ])("recognizes $provider ($template)", ({ value, template, provider, env }) => {
    const found = detectCredential(`  ${value}\n`);
    expect(found?.templateId).toBe(template);
    expect(found?.provider).toBe(provider);
    expect(found?.env).toEqual(env);
  });

  it("recognizes AWS key IDs, including temporary ones, and a pasted ID plus secret", () => {
    expect(detectCredential(fakeAwsId)).toMatchObject({ templateId: "aws", values: { accessKeyId: fakeAwsId } });
    expect(detectCredential(fakeAwsTempId)).toMatchObject({ templateId: "aws", values: { accessKeyId: fakeAwsTempId } });
    expect(detectCredential(`${fakeAwsId},${fakeAwsSecret}`)).toMatchObject({
      templateId: "aws",
      values: { accessKeyId: fakeAwsId, secretAccessKey: fakeAwsSecret }
    });
  });

  it("recognizes OpenSSH and PEM private key blocks", () => {
    expect(detectCredential(fakePem("OPENSSH "))).toMatchObject({ templateId: "ssh", label: "OpenSSH private key" });
    expect(detectCredential(fakePem("RSA "))).toMatchObject({ templateId: "ssh", label: "PEM private key" });
    expect(detectCredential(fakePem(""))).toMatchObject({ templateId: "ssh" });
    // mismatched armor is not a key block
    expect(detectCredential(fakePem("RSA ").replace("END RSA", "END EC"))).toBeNull();
  });

  it("splits a database URL into host, user, password and the full URL", () => {
    const url = join("postgres", "://app_user:", "synthetic-pass", "@db.example.test:5432/orders");
    const { draft, detection } = draftFromPaste(url);
    expect(detection?.templateId).toBe("database");
    const byKey = Object.fromEntries(draft.fields.map((field) => [field.key, field]));
    expect(byKey.host).toMatchObject({ value: "db.example.test", env: "PGHOST" });
    expect(byKey.user).toMatchObject({ value: "app_user", env: "PGUSER" });
    expect(byKey.password).toMatchObject({ value: "synthetic-pass", env: "PGPASSWORD" });
    expect(byKey.connectionUrl).toMatchObject({ value: url, env: "DATABASE_URL", kind: "secret" });
    expect(draft.commands).toEqual(["psql"]);
  });

  it.each([
    "",
    "hello world",
    "The risk-assessment for sk- prefixed keys is in the doc.",
    "akia" + "z".repeat(16),
    join("AK", "IA", "Z".repeat(15)),
    join("AK", "IA", "Z".repeat(17)),
    join("gh", "p_", "short"),
    join("sk", "-ant-", "short"),
    join("sk", "-", "x".repeat(10)),
    "please use ghp_ tokens with care",
    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
    "https://example.test/path?q=1",
    "correct horse battery staple",
    "xoxb",
    "postgres is a database"
  ])("does not guess on ordinary text: %j", (value) => {
    expect(detectCredential(value)).toBeNull();
  });

  it("does not match random text over many samples", () => {
    let seed = 7;
    const random = () => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed / 2147483648;
    };
    const alphabet = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,;:!?'\"()-\n";
    for (let i = 0; i < 2000; i++) {
      const length = 5 + Math.floor(random() * 80);
      let text = "";
      for (let j = 0; j < length; j++) text += alphabet[Math.floor(random() * alphabet.length)];
      expect(detectCredential(text), text).toBeNull();
    }
  });

  it("keeps an unknown value in the Other API token template", () => {
    const { draft, detection } = draftFromPaste("  opaque-synthetic-value  ");
    expect(detection).toBeNull();
    expect(draft.templateId).toBe("api-token");
    expect(draft.fields[0]).toMatchObject({ key: "token", value: "opaque-synthetic-value" });
  });

  it("pre-fills name, provider, env and commands from a paste, all still editable", () => {
    const { draft } = draftFromPaste(fakeAwsId);
    expect(draft).toMatchObject({ templateId: "aws", title: "AWS access key", provider: "aws", commands: ["aws"], detected: "AWS access key" });
    const edited = updateField({ ...draft, title: "Prod deploy", commands: ["aws", "terraform"] }, draft.fields[0]!.id, { env: "SGW_AWS_ID" });
    expect(buildSavePlan(fill(edited, { secretAccessKey: fakeAwsSecret }))[0]!.payload).toMatchObject({
      name: "Prod deploy Access key ID", injectEnv: "SGW_AWS_ID", allowedCommands: ["aws", "terraform"]
    });
  });
});

describe("template field mapping", () => {
  const expected: Record<TemplateId, Array<[string, string, string]>> = {
    github: [["Token", "secret", "GITHUB_TOKEN"]],
    aws: [["Access key ID", "secret", "AWS_ACCESS_KEY_ID"], ["Secret access key", "secret", "AWS_SECRET_ACCESS_KEY"], ["Region", "text", "AWS_REGION"]],
    ai: [["API key", "secret", "OPENAI_API_KEY"]],
    ssh: [["Private key", "multiline", ""], ["Passphrase", "secret", ""]],
    database: [["Host", "text", "DB_HOST"], ["Port", "text", "DB_PORT"], ["Database name", "text", "DB_NAME"], ["User", "username", "DB_USER"], ["Password", "secret", "DB_PASSWORD"]],
    login: [["Website", "url", ""], ["Username", "username", ""], ["Password", "secret", ""]],
    "api-token": [["Token", "secret", "API_TOKEN"]],
    password: [["Password", "secret", ""]],
    custom: [["Secret", "secret", ""]]
  };

  it("offers the nine templates in order", () => {
    expect(credentialTemplates.map((template) => template.id)).toEqual(Object.keys(expected));
  });

  it.each(Object.entries(expected))("maps %s to its labelled fields", (id, fields) => {
    const draft = draftFromTemplate(id as TemplateId);
    expect(draft.fields.map((field) => [field.label, field.kind, field.env])).toEqual(fields);
    expect(new Set(draft.fields.map((field) => field.id)).size).toBe(draft.fields.length);
  });

  it("marks optional template fields", () => {
    expect(draftFromTemplate("aws").fields.find((field) => field.key === "region")?.optional).toBe(true);
    expect(draftFromTemplate("ssh").fields.find((field) => field.key === "passphrase")?.optional).toBe(true);
  });
});

describe("custom fields", () => {
  it("adds, reorders and removes fields", () => {
    let draft = draftFromTemplate("custom");
    draft = addField(draft, "username");
    draft = addField(draft, "otp");
    expect(draft.fields.map((field) => field.kind)).toEqual(["secret", "username", "otp"]);
    const otp = draft.fields[2]!.id;
    draft = moveField(draft, otp, -1);
    expect(draft.fields.map((field) => field.kind)).toEqual(["secret", "otp", "username"]);
    expect(moveField(draft, draft.fields[0]!.id, -1)).toBe(draft);
    expect(moveField(draft, draft.fields[2]!.id, 1)).toBe(draft);
    draft = removeField(draft, otp);
    expect(draft.fields.map((field) => field.kind)).toEqual(["secret", "username"]);
  });

  it("stores Secret, Multi-line / key and One-time code as secrets and the rest as metadata", () => {
    expect(["secret", "multiline", "otp"].every((kind) => isSecretKind(kind as never))).toBe(true);
    expect(["text", "username", "url", "email", "date"].some((kind) => isSecretKind(kind as never))).toBe(false);
    let draft = draftFromTemplate("custom");
    for (const kind of ["text", "secret", "username", "url", "email", "date", "multiline", "otp"] as const) draft = addField(draft, kind);
    const { secrets, metadata } = splitFields(draft);
    expect(secrets.map((field) => field.kind)).toEqual(["secret", "secret", "multiline", "otp"]);
    expect(metadata.map((field) => field.kind)).toEqual(["text", "username", "url", "email", "date"]);
    expect(secrets.every((field) => field.handleType)).toBe(true);
    expect(metadata.every((field) => field.handleType === undefined)).toBe(true);
  });

  it("changes a field between secret and metadata kinds", () => {
    let draft = addField(draftFromTemplate("custom"), "text");
    const id = draft.fields[1]!.id;
    draft = changeFieldKind(draft, id, "secret");
    expect(draft.fields[1]).toMatchObject({ kind: "secret", handleType: "api-token" });
    draft = changeFieldKind(draft, id, "email");
    expect(draft.fields[1]!.handleType).toBeUndefined();
  });

  it("reports what blocks saving", () => {
    let draft = draftFromTemplate("custom");
    expect(draftProblems(draft)).toContain("Add a name.");
    draft = { ...draft, title: "Custom" };
    expect(draftProblems(draft)).toContain("Fill in at least one secret field.");
    draft = updateField(draft, draft.fields[0]!.id, { value: "synthetic", env: "1BAD" });
    expect(draftProblems(draft)).toEqual(["1BAD is not a valid environment variable name."]);
    draft = addField(draft, "text");
    draft = updateField(draft, draft.fields[0]!.id, { env: "SAME" });
    draft = updateField(draft, draft.fields[1]!.id, { env: "SAME", value: "x" });
    expect(draftProblems(draft)).toEqual(["SAME is used by more than one field."]);
  });
});

describe("save payloads", () => {
  const values: Record<TemplateId, Record<string, string>> = {
    github: { token: fakeGithub },
    aws: { accessKeyId: fakeAwsId, secretAccessKey: fakeAwsSecret, region: "us-west-2" },
    ai: { apiKey: fakeAnthropic },
    ssh: { privateKey: fakePem("OPENSSH ") },
    database: { host: "db.example.test", user: "app_user", password: "synthetic-pass" },
    login: { url: "https://example.test", username: "someone", password: "synthetic-pass" },
    "api-token": { token: "synthetic-token" },
    password: { password: "synthetic-pass" },
    custom: {}
  };

  const plans: Record<string, unknown> = {};
  it.each(Object.keys(values) as TemplateId[])("builds the %s payload", (id) => {
    let draft = fill(draftFromTemplate(id), values[id]);
    if (id === "custom") draft = updateField({ ...draft, title: "My custom" }, draft.fields[0]!.id, { value: "synthetic", env: "MY_SECRET" });
    expect(draftProblems(draft)).toEqual([]);
    const plan = buildSavePlan(draft);
    const summary = plan.map(({ payload }) => ({ name: payload.name, type: payload.type, injectEnv: payload.injectEnv, provider: payload.provider, allowedCommands: payload.allowedCommands, backend: payload.backend, metadata: payload.details?.fields }));
    plans[id] = summary;
    for (const item of plan) expect(item.payload.details?.item).toBe(draft.title);
  });

  it("matches the expected payload for every template", () => {
    expect(plans).toMatchInlineSnapshot(`
      {
        "ai": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": "OPENAI_API_KEY",
            "metadata": undefined,
            "name": "AI API key",
            "provider": "openai",
            "type": "api-token",
          },
        ],
        "api-token": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": "API_TOKEN",
            "metadata": undefined,
            "name": "API token",
            "provider": undefined,
            "type": "api-token",
          },
        ],
        "aws": [
          {
            "allowedCommands": [
              "aws",
            ],
            "backend": "keychain",
            "injectEnv": "AWS_ACCESS_KEY_ID",
            "metadata": [
              {
                "env": "AWS_REGION",
                "kind": "text",
                "label": "Region",
                "value": "us-west-2",
              },
            ],
            "name": "AWS access key Access key ID",
            "provider": "aws",
            "type": "access-key",
          },
          {
            "allowedCommands": [
              "aws",
            ],
            "backend": "keychain",
            "injectEnv": "AWS_SECRET_ACCESS_KEY",
            "metadata": undefined,
            "name": "AWS access key Secret access key",
            "provider": "aws",
            "type": "access-key",
          },
        ],
        "custom": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": "MY_SECRET",
            "metadata": undefined,
            "name": "My custom",
            "provider": undefined,
            "type": "api-token",
          },
        ],
        "database": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": "DB_PASSWORD",
            "metadata": [
              {
                "env": "DB_HOST",
                "kind": "text",
                "label": "Host",
                "value": "db.example.test",
              },
              {
                "env": "DB_USER",
                "kind": "username",
                "label": "User",
                "value": "app_user",
              },
            ],
            "name": "Database",
            "provider": undefined,
            "type": "password",
          },
        ],
        "github": [
          {
            "allowedCommands": [
              "gh",
              "git",
            ],
            "backend": "keychain",
            "injectEnv": "GITHUB_TOKEN",
            "metadata": undefined,
            "name": "GitHub token",
            "provider": "github",
            "type": "api-token",
          },
        ],
        "login": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": undefined,
            "metadata": [
              {
                "kind": "url",
                "label": "Website",
                "value": "https://example.test",
              },
              {
                "kind": "username",
                "label": "Username",
                "value": "someone",
              },
            ],
            "name": "Login",
            "provider": undefined,
            "type": "password",
          },
        ],
        "password": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": undefined,
            "metadata": undefined,
            "name": "Password",
            "provider": undefined,
            "type": "password",
          },
        ],
        "ssh": [
          {
            "allowedCommands": [],
            "backend": "keychain",
            "injectEnv": undefined,
            "metadata": undefined,
            "name": "SSH key",
            "provider": "ssh",
            "type": "ssh-key",
          },
        ],
      }
    `);
  });

  it("puts metadata on the first handle only and links the rest at save time", () => {
    let draft = fill(draftFromTemplate("aws"), values.aws);
    draft = addField(draft, "text");
    draft = updateField(draft, draft.fields[3]!.id, { label: "MFA serial", value: "arn:aws:iam::000000000000:mfa/synthetic", env: "AWS_MFA_SERIAL" });
    draft = addField(draft, "secret");
    draft = updateField(draft, draft.fields[4]!.id, { label: "Session token", value: "synthetic-session", env: "AWS_SESSION_TOKEN" });
    draft = { ...draft, title: "AWS prod deploy", expiresAt: "2027-03-31", notes: "rotate quarterly", tags: ["prod", " prod ", "aws"] };
    const plan = buildSavePlan(draft);
    expect(plan.map((item) => item.payload.name)).toEqual([
      "AWS prod deploy Access key ID",
      "AWS prod deploy Secret access key",
      "AWS prod deploy Session token"
    ]);
    expect(plan[0]!.payload.details).toEqual({
      item: "AWS prod deploy",
      field: "Access key ID",
      fields: [
        { label: "Region", kind: "text", value: "us-west-2", env: "AWS_REGION" },
        { label: "MFA serial", kind: "text", value: "arn:aws:iam::000000000000:mfa/synthetic", env: "AWS_MFA_SERIAL" }
      ],
      expiresAt: "2027-03-31",
      notes: "rotate quarterly",
      tags: ["prod", "aws"]
    });
    expect(plan[1]!.payload.details).toEqual({ item: "AWS prod deploy", field: "Secret access key", expiresAt: "2027-03-31", tags: ["prod", "aws"] });
    expect(withLink(plan[1]!.payload, "s-gw:access-key:primary").details?.linkedTo).toBe("s-gw:access-key:primary");
    expect(withLink(plan[0]!.payload, undefined)).toBe(plan[0]!.payload);
    // no secret value leaks into details
    const detailsJson = JSON.stringify(plan.map((item) => item.payload.details));
    expect(detailsJson).not.toContain(fakeAwsSecret);
    expect(detailsJson).not.toContain(fakeAwsId);
    expect(detailsJson).not.toContain("synthetic-session");
  });

  it("skips empty optional secrets and uses the title alone for a single secret", () => {
    const plan = buildSavePlan(fill(draftFromTemplate("ssh"), { privateKey: fakePem("") }));
    expect(plan).toHaveLength(1);
    expect(plan[0]!.payload).toMatchObject({ name: "SSH key", type: "ssh-key" });
    expect(plan[0]!.payload).not.toHaveProperty("injectEnv");
  });
});
