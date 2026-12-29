import {
  assertBrowserEnrollmentEnabled,
  parseFieldSpec,
  publicIntentView,
  type BrowserEnrollmentField
} from "./browser-enrollment.js";
import { startBrowserEnrollmentBroker } from "./browser-enrollment-broker.js";
import {
  browserEnrollmentDoctor,
  disableBrowserEnrollment,
  enableBrowserEnrollment,
  installNativeHost,
  uninstallNativeHost
} from "./browser-enrollment-install.js";
import type { SecretStore } from "./store.js";
import type { ApprovalPolicyDecision, SecretType } from "./types.js";
import { unknownCommandMessage } from "./command-suggest.js";

type Flags = Record<string, string | boolean | string[]>;

export interface BrowserEnrollmentCliDeps {
  printJson(value: unknown): void;
  getFlag(flags: Flags, key: string): string | undefined;
  getFlagList(flags: Flags, key: string): string[];
  parseDurationMs(input: string): number;
  waitForever(): Promise<void>;
}

export const BROWSER_ENROLLMENT_HELP = `  s-gw browser-enrollment enable|disable|doctor            (experimental, off by default)
  s-gw browser-enrollment request --origin ORIGIN --field NAME:TYPE:SELECTOR [--field ...] --use TEXT [--ttl 10m] [--inject-env NAME=ENV]
  s-gw browser-enrollment status|approve|deny|cancel INTENT_ID
  s-gw browser-enrollment list
  s-gw browser-enrollment policy list
  s-gw browser-enrollment policy add --decision allow|ask|deny --origin ORIGIN [--agent NAME] [--type TYPE] [--duration 8h] [--name NAME]
  s-gw browser-enrollment policy delete RULE_ID
  s-gw browser-enrollment serve
  s-gw browser-enrollment install-host [--extension-id ID] [--manifest-dir DIR]
  s-gw browser-enrollment uninstall-host [--manifest-dir DIR]
`;

export async function handleBrowserEnrollmentCommand(
  store: SecretStore,
  args: string[],
  flags: Flags,
  deps: BrowserEnrollmentCliDeps
): Promise<void> {
  const [sub, target, extra] = args;

  if (sub === "enable") {
    deps.printJson({ enabled: true, marker: await enableBrowserEnrollment(store.home), experimental: true });
    return;
  }
  if (sub === "disable") {
    await disableBrowserEnrollment(store.home);
    deps.printJson({ enabled: false });
    return;
  }
  if (sub === "doctor") {
    deps.printJson(await browserEnrollmentDoctor({ home: store.home, manifestDirs: deps.getFlagList(flags, "manifest-dir") }));
    return;
  }
  if (sub === "install-host") {
    deps.printJson(await installNativeHost({
      home: store.home,
      extensionIds: deps.getFlagList(flags, "extension-id"),
      manifestDirs: deps.getFlagList(flags, "manifest-dir")
    }));
    return;
  }
  if (sub === "uninstall-host") {
    deps.printJson(await uninstallNativeHost({ home: store.home, manifestDirs: deps.getFlagList(flags, "manifest-dir") }));
    return;
  }

  assertBrowserEnrollmentEnabled(store.home);

  if (sub === "request") {
    const origin = deps.getFlag(flags, "origin");
    if (!origin) throw new Error("browser-enrollment request needs --origin.");
    const fields = deps.getFlagList(flags, "field").map(parseFieldSpec);
    applyInjectEnvs(fields, deps.getFlagList(flags, "inject-env"));
    const ttl = deps.getFlag(flags, "ttl");
    const intent = await store.createBrowserEnrollment({
      origin,
      fields,
      intendedUse: deps.getFlag(flags, "use") || "",
      ttlMs: ttl ? deps.parseDurationMs(ttl) : undefined
    });
    deps.printJson(intentReply(intent));
    return;
  }
  if (sub === "status") {
    deps.printJson(intentReply(await store.getBrowserEnrollment(requireId(target, "status"))));
    return;
  }
  if (sub === "list") {
    deps.printJson((await store.listBrowserEnrollments()).map(publicIntentView));
    return;
  }
  if (sub === "approve" || sub === "deny" || sub === "cancel") {
    deps.printJson(publicIntentView(await store.decideBrowserEnrollment(requireId(target, sub), sub)));
    return;
  }
  if (sub === "policy") {
    if (target === "list" || !target) {
      deps.printJson(await store.listBrowserEnrollmentRules());
      return;
    }
    if (target === "add") {
      const duration = deps.getFlag(flags, "duration");
      deps.printJson(await store.addBrowserEnrollmentRule({
        name: deps.getFlag(flags, "name"),
        decision: (deps.getFlag(flags, "decision") || "") as ApprovalPolicyDecision,
        origins: deps.getFlagList(flags, "origin"),
        agents: deps.getFlagList(flags, "agent"),
        secretTypes: deps.getFlagList(flags, "type") as SecretType[],
        durationMs: duration ? deps.parseDurationMs(duration) : undefined
      }));
      return;
    }
    if (target === "delete") {
      deps.printJson(await store.deleteBrowserEnrollmentRule(requireId(extra, "policy delete")));
      return;
    }
    throw new Error(unknownCommandMessage(["browser-enrollment", "policy", target]));
  }
  if (sub === "serve") {
    const broker = await startBrowserEnrollmentBroker(store);
    deps.printJson({ serving: true, socket: broker.socketPath, pid: process.pid, stop: `kill ${process.pid}` });
    await deps.waitForever();
    await broker.close();
    return;
  }

  throw new Error(unknownCommandMessage(["browser-enrollment", ...(sub ? [sub] : [])]));
}

function requireId(value: string | undefined, label: string): string {
  if (!value) throw new Error(`browser-enrollment ${label} needs an id.`);
  return value;
}

function applyInjectEnvs(fields: BrowserEnrollmentField[], specs: string[]): void {
  for (const spec of specs) {
    const [name, env] = spec.split("=");
    const field = fields.find((item) => item.name === name);
    if (!field || !env) throw new Error("--inject-env must look like FIELD=ENV_NAME for a listed field.");
    field.injectEnv = env;
  }
}

export function intentReply(intent: Parameters<typeof publicIntentView>[0]) {
  const view = publicIntentView(intent);
  return {
    ...view,
    approvalRequired: intent.state === "pending",
    localApprovalCommand: intent.state === "pending" ? `s-gw browser-enrollment approve ${intent.id}` : undefined,
    next: nextStep(intent.state)
  };
}

function nextStep(state: string): string {
  if (state === "pending") return "Wait for the operator to approve, then open the page in the browser with the s-gw extension. Poll status for handles.";
  if (state === "approved") return "Open or reload the page in the browser with the s-gw extension; the extension captures the fields. Poll status for handles.";
  if (state === "enrolled") return "Use the returned handles through normal s-gw requests. Enrollment does not authorize any command.";
  return "This intent is finished. Start a new intent to try again.";
}
