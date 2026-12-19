import { spawn, type ChildProcess } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { ReleaseChecker } from "../src/update-check.js";
import { sampleState } from "../src/console-ui/src/lib/sample-data.js";

const CHROME_CANDIDATES = [
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  process.env.SGW_E2E_CHROME || ""
];

function findChrome(): string | undefined {
  return CHROME_CANDIDATES.find((p) => p && existsSync(p));
}

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const chromePath = findChrome();
const hasReactBuild = existsSync(path.join(repoRoot, "dist/console-ui/index.html"));
const describeBrowser = chromePath && hasReactBuild ? describe : describe.skip;

const probeRoot = process.env.SGW_TOAST_PROBE_ROOT;
let tmpHome = "";
let profileDir = "";
let running: RunningConsoleServer | undefined;
let chrome: ChildProcess | undefined;
let cdp: Cdp | undefined;
let oldEnv: NodeJS.ProcessEnv;

beforeEach(async () => {
  oldEnv = { ...process.env };
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-react-browser-"));
  profileDir = await mkdtemp(path.join(os.tmpdir(), "sgw-react-chrome-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  delete process.env.SGW_MASTER_PASSPHRASE;
});

afterEach(async () => {
  cdp?.dispose();
  cdp = undefined;
  await stopChrome();
  if (running) {
    await running.close();
    running = undefined;
  }
  process.env = oldEnv;
  await rm(tmpHome, { recursive: true, force: true }).catch(() => {});
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true }).catch(() => {});
  await rm(profileDir, { recursive: true, force: true }).catch(() => {});
});

describeBrowser("React local console (real headless Chrome)", () => {
  const addCredentialCases = [false, true].flatMap((nativeShell) =>
    [200, 640].flatMap((height) => [false, true].flatMap((multiline) =>
      [false, true].map((nameFocused) => ({ nativeShell, height, multiline, nameFocused }))))
  );

  it.each(addCredentialCases)(
    "keeps Add credential reachable at 320x$height (native-shell=$nativeShell, multiline=$multiline, name-focused=$nameFocused)",
    async ({ nativeShell, height, multiline, nameFocused }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const trigger = nativeShell ? ".sgw-native-action-add" : ".sgw-topbar [data-slot=dialog-trigger]";
      const dialog = "[data-slot=dialog-content]";
      const scroller = `document.querySelector('${dialog} [data-add-credential-scroll]') ?? document.querySelector('${dialog}')`;
      const nameField = 'input[placeholder="Name"]';
      const typeField = '[role="combobox"]';
      const providerField = 'input[placeholder^="Provider,"]';
      const envField = 'input[placeholder^="Inject env,"]';
      const commandField = 'input[placeholder^="Allowed command,"]';
      const valueField = 'textarea[placeholder="Credential value"]';
      const create = "[data-add-credential-create]";
      const discard = '[data-slot=dialog-footer] button:not([data-add-credential-create])';
      const close = "[data-slot=dialog-close]";
      const errorMessage = "Synthetic Create failure";
      const name = "Synthetic test credential";
      const value = multiline
        ? "  \tSynthetic café\n\n" + Array.from({ length: 48 }, (_, i) => `  generated line ${i} \t`).join("\n") + "\n  \n"
        : "synthetic-unbroken-" + "x".repeat(4096);

      const focusIs = (selector: string) => client.eval<boolean>(
        `document.activeElement === document.querySelector(${JSON.stringify(selector)})`
      );
      const tabTo = async (selector: string) => {
        await pressCredentialKey(client, "Tab", 9);
        await waitFor(() => focusIs(`${dialog} ${selector}`), `focus on ${selector}`);
      };
      const insert = (text: string) => client.send("Input.insertText", { text });
      const centerIsHittable = (selector: string) => client.eval<boolean>(`(() => {
        const target = document.querySelector(${JSON.stringify(selector)});
        const { x, y, width, height } = target.getBoundingClientRect();
        return target.contains(document.elementFromPoint(x + width / 2, y + height / 2));
      })()`);

      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(trigger)}))`), "Add credential trigger");
      await waitFor(() => fixture.refreshes > 0, "initial mocked state");
      await waitFor(() => centerIsHittable(trigger), "Add credential trigger can be clicked");
      await client.eval(`document.querySelector(${JSON.stringify(trigger)}).focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${dialog}'))`), "keyboard opens Add credential");
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "initial name focus");
      expect(await client.eval<boolean>(`document.querySelector('${dialog} ${create}').disabled`)).toBe(true);
      await insert(name);
      expect(await client.eval<boolean>(`document.querySelector('${dialog} ${create}').disabled`)).toBe(true);
      if (multiline) {
        await tabTo(typeField);
        await chooseSelectOption(client, `${dialog} ${typeField}`, "Private key");
        await waitFor(() => focusIs(`${dialog} ${typeField}`), "focus returns from the type picker");
        await tabTo(providerField);
        await insert("synthetic-provider");
        await tabTo(envField);
        await insert("SYNTHETIC_TEST_VALUE");
        await tabTo(commandField);
        await insert("synthetic-command");
      } else {
        for (const field of [typeField, providerField, envField, commandField]) await tabTo(field);
      }
      await tabTo(valueField);
      await insert(value);
      await waitFor(() => client.eval<boolean>(`!document.querySelector('${dialog} ${create}').disabled`), "Create becomes enabled");

      const layout = await client.eval<{ top: number; bottom: number; horizontalOverflow: number }>(`(() => {
        const dialog = document.querySelector('${dialog}');
        const { top, bottom } = dialog.getBoundingClientRect();
        const centerY = (selector) => {
          const { top, height } = dialog.querySelector(selector).getBoundingClientRect();
          return top + height / 2;
        };
        return {
          top, bottom, horizontalOverflow: dialog.scrollWidth - dialog.clientWidth,
          createY: centerY('${create}'), closeY: centerY('${close}')
        };
      })()`);
      expect(layout.top, `dialog outside viewport: ${JSON.stringify(layout)}`).toBeGreaterThanOrEqual(0);
      expect(layout.bottom).toBeLessThanOrEqual(height);
      expect(layout.horizontalOverflow).toBeLessThanOrEqual(1);
      const valuePoint = await client.eval<{ x: number; y: number }>(`(() => {
        const field = document.querySelector(${JSON.stringify(valueField)});
        field.scrollIntoView({ block: "center" });
        field.scrollTop = 0;
        const { left, top, width, height } = field.getBoundingClientRect();
        return { x: left + width / 2, y: top + height / 2 };
      })()`);
      await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", ...valuePoint, deltaX: 0, deltaY: 600 });
      await waitFor(
        () => client.eval<boolean>(`document.querySelector(${JSON.stringify(valueField)}).scrollTop > 0`),
        "wheel scrolls the long credential value"
      );
      await tabTo(create);
      expect(await centerIsHittable(`${dialog} ${create}`)).toBe(true);
      await tabTo(discard);
      await tabTo(close);
      expect(await centerIsHittable(`${dialog} ${close}`)).toBe(true);
      await pressCredentialKey(client, "Tab", 9);
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "focus wraps to name");
      await client.eval(`(${scroller}).scrollTop = 0`);
      if (height === 200 || !(await centerIsHittable(`${dialog} ${create}`))) {
        const rect = await client.eval<{ x: number; y: number }>(`(() => {
          const { left, top } = (${scroller}).getBoundingClientRect();
          return { x: left + 8, y: top + 12 };
        })()`);
        await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", ...rect, deltaX: 0, deltaY: 600 });
        await waitFor(() => client.eval<boolean>(`(${scroller}).scrollTop > 0`), "wheel scrolls dialog");
        expect(await centerIsHittable(`${dialog} ${create}`)).toBe(true);
      }

      const expected = JSON.stringify({
        name,
        type: multiline ? "private-key" : "api-token",
        ...(multiline ? { provider: "synthetic-provider", injectEnv: "SYNTHETIC_TEST_VALUE" } : {}),
        allowedCommands: multiline ? ["synthetic-command"] : [],
        value,
        backend: "keychain"
      });
      await clickElement(client, `${dialog} ${create}`);
      await waitFor(() => fixture.posts.length === 1, "mock receives Create POST");
      expect(fixture.posts[0]!.body === expected).toBe(true);
      expect(await client.eval<boolean>(`document.querySelector('${dialog} ${create}').disabled`)).toBe(true);
      await clickElement(client, `${dialog} ${create}`);
      expect(fixture.posts).toHaveLength(1);

      const expectVisibleFailure = async (post: number) => {
        if (nameFocused) {
          await client.eval(`document.querySelector(${JSON.stringify(nameField)}).scrollIntoView({ block: "nearest" })`);
          await clickElement(client, `${dialog} ${nameField}`);
          await waitFor(() => focusIs(`${dialog} ${nameField}`), "user focuses Name while Create is pending");
        }
        await fixture.reply(fixture.posts[post]!.id, 503, { error: errorMessage });
        await waitFor(() => client.eval<boolean>(`[...document.querySelectorAll('[data-sonner-toast] [data-title]')]
          .filter((node) => node.textContent === ${JSON.stringify(errorMessage)}).length === ${post + 1}
          && !document.querySelector('${dialog} ${create}').disabled`), "one original error toast per Create attempt");
        const errorState = await client.eval(`(() => {
          const modal = document.querySelector('${dialog}');
          const feedback = modal.querySelector('[role=alert]');
          const range = document.createRange();
          if (feedback) range.selectNodeContents(feedback);
          const rects = [...range.getClientRects()];
          const visible = rects.length > 0 && rects.every(({ left, top, right, bottom }) =>
            left >= 0 && top >= 0 && right <= innerWidth && bottom <= innerHeight
            && feedback.contains(document.elementFromPoint((left + right) / 2, (top + bottom) / 2)));
          const submit = modal.querySelector('${create}');
          return {
            text: feedback?.textContent,
            unoccluded: visible,
            focus: document.activeElement === submit
              ? "Retry Create"
              : document.activeElement?.getAttribute("placeholder") ?? document.activeElement?.getAttribute("data-slot")
          };
        })()`);
        expect(errorState).toEqual({ text: "Save unconfirmed", unoccluded: true, focus: nameFocused ? "Name" : "Retry Create" });
        expect(await client.eval<boolean>(`document.querySelector('${dialog}')?.innerText.includes('Attempt ${post + 1} may still take effect')`)).toBe(true);
        expect(await centerIsHittable(`${dialog} ${nameFocused ? nameField : create}`)).toBe(true);
        expect(await centerIsHittable(`${dialog} ${close}`)).toBe(true);

        const { root } = await client.send("DOM.getDocument") as { root: { nodeId: number } };
        const { nodeId } = await client.send("DOM.querySelector", {
          nodeId: root.nodeId, selector: `${dialog} [role=alert]`
        }) as { nodeId: number };
        const { nodes } = await client.send("Accessibility.getPartialAXTree", {
          nodeId, fetchRelatives: false
        }) as { nodes: Array<{ ignored: boolean; role: { value: string } }> };
        expect(nodes[0]).toMatchObject({ ignored: false, role: { value: "alert" } });
        expect((await client.eval<string>(`document.querySelector(${JSON.stringify(valueField)}).value`)) === value).toBe(true);
        expect(fixture.posts).toHaveLength(post + 1);
      };

      await expectVisibleFailure(0);
      if (nameFocused) {
        for (const field of [typeField, providerField, envField, commandField, valueField, create]) await tabTo(field);
      }
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => fixture.posts.length === 2, "mock receives keyboard retry");
      expect(fixture.posts[1]!.body === expected).toBe(true);
      expect(await client.eval<boolean>(`Boolean(document.querySelector('${dialog} [role=alert]'))`)).toBe(false);
      await expectVisibleFailure(1);

      if (nameFocused && !(await centerIsHittable(`${dialog} ${create}`))) {
        const wheelTarget = await client.eval<{ x: number; y: number }>(`(() => {
          const { left, top } = (${scroller}).getBoundingClientRect();
          return { x: left + 8, y: top + 12 };
        })()`);
        await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", ...wheelTarget, deltaX: 0, deltaY: 600 });
        await waitFor(() => centerIsHittable(`${dialog} ${create}`), "pointer can reach Create after scrolling");
      }
      await clickElement(client, `${dialog} ${create}`);
      await waitFor(() => fixture.posts.length === 3, "mock receives pointer retry");
      expect(fixture.posts[2]!.body === expected).toBe(true);
      const refreshes = fixture.refreshes;
      await fixture.reply(fixture.posts[2]!.id, 200, { handle: "synthetic-handle" });
      await waitFor(() => fixture.refreshes > refreshes, "success refreshes mocked state");
      await waitFor(() => focusIs(trigger), "focus returns after success");

      // Moving away from the submit point lets a hovered toast stack collapse.
      const hadExpandedToast = await client.eval<boolean>(`Boolean(document.querySelector('[data-sonner-toast][data-expanded="true"]'))`);
      await client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
      if (hadExpandedToast) {
        await waitFor(() => client.eval<boolean>(`!document.querySelector('[data-sonner-toast][data-expanded="true"]')`), "toast stack collapses as the pointer leaves");
      }
      await waitFor(() => centerIsHittable(trigger), "Add credential trigger can be clicked again");
      await clickElement(client, trigger);
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "pointer reopen");
      expect(await client.eval<string>(`document.querySelector(${JSON.stringify(valueField)}).value`)).toBe("");
      expect(await client.eval<boolean>(`Boolean(document.querySelector('${dialog} [role=alert]'))`)).toBe(true);
      expect(await centerIsHittable(`${dialog} ${close}`)).toBe(true);
      await clickElement(client, `${dialog} ${close}`);
      await waitFor(() => focusIs(trigger), "focus returns after Close");

      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "keyboard reopen after Close");
      await pressCredentialKey(client, "Escape", 27);
      await waitFor(() => focusIs(trigger), "focus returns after Escape");
      expect(fixture.posts).toHaveLength(3);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  const pendingDraftCases = [false, true].flatMap((nativeShell) =>
    [200, 640].flatMap((height) =>
      ["all", "optional", "type", "restored", "unchanged"].map((mode) => ({ nativeShell, height, mode }))
    )
  );

  it.each(pendingDraftCases)(
    "preserves edits made during Create (native=$nativeShell, height=$height, mode=$mode)",
    async ({ nativeShell, height, mode }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      const fields = {
        name: form.name,
        value: form.value,
        provider: `${form.dialog} input[placeholder^="Provider,"]`,
        injectEnv: `${form.dialog} input[placeholder^="Inject env,"]`,
        command: `${form.dialog} input[placeholder^="Allowed command,"]`
      };
      const type = `${form.dialog} [role=combobox]`;
      const initial = {
        name: "Synthetic submitted draft",
        value: "  \tsynthetic first line\nsynthetic café \t\n",
        provider: "synthetic-original-provider",
        injectEnv: "SYNTHETIC_ORIGINAL_ENV",
        command: "synthetic-original-command",
        type: "API token"
      };
      const newer = {
        name: "Synthetic unsent draft",
        value: "  \tsynthetic newer line\n\nβ  \t\n",
        provider: "synthetic-new-provider",
        injectEnv: "SYNTHETIC_NEW_ENV",
        command: "synthetic-new-command",
        type: initial.type
      };
      const expectedBody = (draft: typeof initial) => JSON.stringify({
        name: draft.name,
        type: draft.type === "Private key" ? "private-key" : "api-token",
        provider: draft.provider,
        injectEnv: draft.injectEnv,
        allowedCommands: [draft.command],
        value: draft.value,
        backend: "keychain"
      });
      const readDraft = () => client.eval<typeof initial>(`(() => {
        const fields = ${JSON.stringify(fields)};
        return {
          ...Object.fromEntries(Object.entries(fields).map(([key, selector]) => [key, document.querySelector(selector).value])),
          type: document.querySelector(${JSON.stringify(type)}).textContent.trim()
        };
      })()`);
      const submit = () => client.eval(`document.querySelector('${form.create}').click()`);
      const dialogOpen = () => client.eval<boolean>(`Boolean(document.querySelector('${form.dialog}'))`);

      await form.open();
      for (const field of Object.keys(fields) as Array<keyof typeof fields>) {
        await form.enter(fields[field], initial[field]);
      }
      await submit();
      await waitFor(() => fixture.posts.length === 1, "original Create request");
      expect(fixture.posts[0]!.body === expectedBody(initial)).toBe(true);
      expect(await form.disabled()).toBe(true);

      const expectedDraft = { ...initial };
      let focusAfterEdit = fields.command;
      if (mode === "all" || mode === "optional") {
        for (const field of ["provider", "injectEnv", "command", "name", "value"] as const) {
          if (mode === "optional" && (field === "name" || field === "value")) continue;
          await form.enter(fields[field], newer[field]);
          expectedDraft[field] = newer[field];
          focusAfterEdit = fields[field];
        }
      } else if (mode === "type") {
        await client.eval(`document.querySelector(${JSON.stringify(type)}).scrollIntoView({ block: "nearest" })`);
        await chooseSelectOption(client, type, "Private key");
        await waitFor(() => form.focused(type), "focus returns to selected type");
        expectedDraft.type = "Private key";
        focusAfterEdit = type;
      } else if (mode === "restored") {
        await form.enter(fields.name, newer.name);
        expect(await form.read(fields.name)).toBe(newer.name);
        await form.enter(fields.name, initial.name);
        focusAfterEdit = fields.name;
      }
      const pendingDraft = await readDraft();
      expect(JSON.stringify(pendingDraft) === JSON.stringify(expectedDraft)).toBe(true);
      expect(await form.focused(focusAfterEdit)).toBe(true);
      expect(await form.disabled()).toBe(true);
      expect(fixture.posts).toHaveLength(1);

      const before = fixture.refreshes;
      await client.eval(`(() => {
        window.syntheticSuccessAt = null;
        new MutationObserver(() => {
          if (window.syntheticSuccessAt === null && [...document.querySelectorAll('[data-sonner-toast] [data-title]')]
              .some((title) => title.textContent === "Credential handle created")) {
            window.syntheticSuccessAt = performance.now();
          }
        }).observe(document.body, { subtree: true, childList: true });
      })()`);
      const releasedAt = await client.eval<number>("performance.now()");
      await fixture.reply(fixture.posts[0]!.id, 200, { handle: "synthetic-original-handle" });
      await waitFor(() => fixture.refreshes === before + 1, "original success refreshes once");
      await waitFor(() => client.eval<boolean>("window.syntheticSuccessAt !== null"), "immediate success toast");
      const toastDelay = await client.eval<number>(`window.syntheticSuccessAt - ${releasedAt}`);
      expect(toastDelay).toBeGreaterThanOrEqual(0);
      expect(toastDelay).toBeLessThan(500);
      const stayedOpen = await dialogOpen();
      const keptFocus = await form.focused(focusAfterEdit);
      if (!stayedOpen) await form.open();
      const after = await readDraft();
      const receipt = {
        submittedMatches: fixture.posts[0]!.body === expectedBody(initial),
        pendingMatches: JSON.stringify(pendingDraft) === JSON.stringify(expectedDraft),
        afterMatches: JSON.stringify(after) === JSON.stringify(mode === "unchanged" ? { ...initial, name: "", value: "" } : expectedDraft),
        stayedOpen, keptFocus,
        refreshes: fixture.refreshes - before, posts: fixture.posts.length, toastDelay
      };
      const key = `${nativeShell ? "compact" : "regular"}-${height}-${mode}`;
      // receipts are only for manual review runs; CI checks the assertions below
      if (probeRoot) writeFileSync(path.join(probeRoot, key + ".json"), JSON.stringify(receipt, null, 2) + "\n");

      expect(fixture.posts).toHaveLength(1);
      expect(fixture.refreshes).toBe(before + 1);
      if (mode === "unchanged") {
        expect(stayedOpen).toBe(false);
        expect(JSON.stringify(after) === JSON.stringify({ ...initial, name: "", value: "" })).toBe(true);
        expect(await form.focused(form.name)).toBe(true);
      } else {
        expect(stayedOpen).toBe(true);
        expect(JSON.stringify(after) === JSON.stringify(expectedDraft)).toBe(true);
        expect(keptFocus).toBe(true);
        expect(await form.disabled()).toBe(false);
        expect(await form.inlineAlert()).toBe(false);
        await submit();
        await waitFor(() => fixture.posts.length === 2, "explicitly submits the retained draft");
        expect(fixture.posts[1]!.body === expectedBody(expectedDraft)).toBe(true);
        await fixture.reply(fixture.posts[1]!.id, 200, { handle: "synthetic-second-handle" });
        await waitFor(() => fixture.refreshes === before + 2, "explicit success refreshes once");
        await waitFor(async () => !(await dialogOpen()), "next unchanged submission clears and closes");
      }
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  const deferredCredentialCases = [
    { nativeShell: false, reopen: true, success: false, type: "API token", kind: "api-token" },
    { nativeShell: false, reopen: true, success: true, type: "Private key", kind: "private-key" },
    { nativeShell: false, reopen: false, success: false, type: "Password", kind: "password" },
    { nativeShell: false, reopen: false, success: true, type: "Credential pair", kind: "credential" },
    { nativeShell: true, reopen: true, success: false, type: "Access key", kind: "access-key" },
    { nativeShell: true, reopen: true, success: true, type: "Private key", kind: "private-key" },
    { nativeShell: true, reopen: false, success: false, type: "Password", kind: "password" },
    { nativeShell: true, reopen: false, success: true, type: "API token", kind: "api-token" }
  ];

  it.each(deferredCredentialCases)(
    "isolates Add credential deferred results (native-shell=$nativeShell, reopened=$reopen, success=$success)",
    async ({ nativeShell, reopen, success, type, kind }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, reopen ? 200 : 640);
      const form = credentialFixtureControls(client, nativeShell);
      const marker = "SYNTHETIC-OLD-" + "XY".repeat(18);
      const original = `  \t${marker}\r\n\r\nsynthetic café \t\r\n`;
      const expectedValue = original.replaceAll("\r\n", "\n");
      const newName = "new synthetic draft";
      const newValue = "  \tNEW-SYNTHETIC-DRAFT\n\nβ  \n";
      const reason = "Credential helper status 17. Unlock the user keyring.";

      await form.open();
      await form.enter(form.name, "old synthetic draft");
      await client.eval(`document.querySelector('${form.dialog} [role=combobox]').scrollIntoView({ block: "nearest" })`);
      await chooseSelectOption(client, `${form.dialog} [role=combobox]`, type);
      await waitFor(() => form.focused(`${form.dialog} [role=combobox]`), "focus returns from the type picker");
      await form.enter(form.value, original);
      expect((await form.read(form.value)) === expectedValue).toBe(true);
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "old POST");
      expect(fixture.posts[0]!.body === JSON.stringify({
        name: "old synthetic draft", type: kind, allowedCommands: [], value: expectedValue, backend: "keychain"
      })).toBe(true);
      await form.escape();
      await form.open();
      await form.enter(form.name, newName);
      await form.enter(form.value, newValue);
      expect(await form.disabled()).toBe(true);
      if (!reopen) await form.escape();

      const beforeResponse = fixture.refreshes;
      const legacyError = `${reason} Input: ${JSON.stringify(expectedValue)}`;
      if (success) {
        await fixture.reply(fixture.posts[0]!.id, 200, { handle: "synthetic-old-handle" });
        await waitFor(() => fixture.refreshes === beforeResponse + 1, "old success refreshes once");
      } else {
        await fixture.reply(fixture.posts[0]!.id, 503, { error: legacyError });
        await waitFor(() => client.eval<boolean>(`document.querySelector('[data-sonner-toast] [data-title]')
          ?.textContent === ${JSON.stringify(legacyError)}`), "old failure uses immediate legacy toast");
        if (reopen) await waitFor(async () => !(await form.disabled()), "old failure releases busy state");
      }

      if (reopen) {
        expect((await form.read(form.name)) === newName).toBe(true);
        expect((await form.read(form.value)) === newValue).toBe(true);
        expect(await form.focused(form.value)).toBe(true);
        expect(await form.inlineAlert()).toBe(!success);
        await form.escape();
      }
      const toastText = success ? "Credential handle created" : reason;
      await waitFor(() => client.eval<boolean>(`document.body.innerText.includes(${JSON.stringify(toastText)})`), "old result toast after close");
      expect(await client.eval<boolean>(`document.body.innerText.includes(${JSON.stringify(marker)})`)).toBe(!success);
      if (!success) expect(fixture.refreshes).toBe(beforeResponse);

      await form.open();
      expect((await form.read(form.name)) === newName).toBe(true);
      expect((await form.read(form.value)) === newValue).toBe(true);
      expect(await form.inlineAlert()).toBe(!success);
      expect(await form.disabled()).toBe(false);
      expect(fixture.posts).toHaveLength(1);
      await form.escape();
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true].flatMap((nativeShell) => [200, 640].map((height) => ({ nativeShell, height }))))(
    "does not restore a late check after navigation (native-shell=$nativeShell, height=$height)",
    async ({ nativeShell, height }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "Create POST before navigation");
      await client.eval(`(() => {
        const original = location.pathname + location.search;
        history.pushState({}, '', '/overview' + location.search);
        window.dispatchEvent(new PopStateEvent('popstate'));
        history.pushState({}, '', original);
        window.dispatchEvent(new PopStateEvent('popstate'));
        window.dispatchEvent(new PopStateEvent('popstate'));
      })()`);
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => form.inlineAlert(), "late failure is visible");
      expect(await client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`)).toBe(false);
      expect(await form.read(form.name)).toBe("example handle");
      expect(await form.read(form.value)).toBe("example value");
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true].flatMap((nativeShell) => [200, 640].map((height) => ({ nativeShell, height }))))(
    "serializes checks across invalidated attempts (native-shell=$nativeShell, height=$height)",
    async ({ nativeShell, height }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "first Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "first check action");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        window.__credentialChecks = [];
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? new Promise((resolve) => { window.__credentialChecks.push(() => {
              const reply = new Response(JSON.stringify({ status: { daemonRunning: true }, handles: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } });
              Object.defineProperty(reply, 'url', { value: location.origin + '/api/state' });
              resolve(reply);
            }); })
          : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`window.__credentialChecks.length === 1`), "first check is pending");
      await form.enter(form.name, "changed draft");
      await form.submit();
      await waitFor(() => fixture.posts.length === 2, "explicit second Create POST");
      await fixture.reply(fixture.posts[1]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`document.querySelector('[data-add-credential-check]')?.disabled === true`), "second check waits for first");
      expect(await client.eval<number>(`window.__credentialChecks.length`)).toBe(1);
      await client.eval(`window.__credentialChecks[0]()`);
      await waitFor(() => client.eval<boolean>(`document.querySelector('[data-add-credential-check]')?.disabled === false`), "second check becomes available");
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`window.__credentialChecks.length === 2`), "explicit second check");
      await client.eval(`window.__credentialChecks[1]()`);
      await waitFor(() => client.eval<boolean>(`document.body.innerText.includes('Matching label not seen in this check.')`), "second check hint");
      expect(fixture.posts).toHaveLength(2);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true].flatMap((nativeShell) => [200, 640].map((height) => ({ nativeShell, height }))))(
    "retains earlier uncertainty across discard and edited retry success (native-shell=$nativeShell, height=$height)",
    async ({ nativeShell, height }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      const discard = `${form.dialog} [data-slot=dialog-footer] button:not([data-add-credential-create])`;
      const warningAssociated = () => client.eval<boolean>(`(() => {
        const submit = document.querySelector(${JSON.stringify(form.create)});
        const warning = document.getElementById(submit?.getAttribute('aria-describedby'));
        return Boolean(warning?.textContent?.includes('Attempt 1 may still take effect'));
      })()`);
      await form.open();
      await form.enter(form.name, "first example");
      await form.enter(form.value, "first value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "first Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => form.inlineAlert(), "first outcome remains unconfirmed");
      await client.eval(`document.querySelector(${JSON.stringify(discard)}).focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-slot=alert-dialog-action]'))`), "discard confirmation");
      await client.eval(`document.querySelector('[data-slot=alert-dialog-action]').focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => form.focused(form.name), "discard completes");
      expect(await client.eval<boolean>(`document.body.innerText.includes('Attempt 1 may still take effect')`)).toBe(true);
      await form.enter(form.name, "second example");
      await form.enter(form.value, "second value");
      expect(await warningAssociated()).toBe(true);
      await form.submit();
      await waitFor(() => fixture.posts.length === 2, "explicit retry POST");
      expect(await warningAssociated()).toBe(true);
      await form.enter(form.name, "later draft");
      const refreshes = fixture.refreshes;
      await fixture.reply(fixture.posts[1]!.id, 200, { handle: "fixture-handle" });
      await waitFor(() => fixture.refreshes > refreshes, "successful retry refreshes");
      expect(await client.eval<boolean>(`document.body.innerText.includes('Attempt 1 may still take effect')`)).toBe(true);
      expect(await warningAssociated()).toBe(true);
      expect((await form.read(form.name)) === "later draft").toBe(true);
      expect(fixture.posts).toHaveLength(2);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "shows a still-pending check after reopening (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 640);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "check action appears");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? new Promise((resolve) => { window.__finishPendingCheck = () => {
              const reply = new Response(JSON.stringify({ status: { daemonRunning: true }, handles: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } });
              Object.defineProperty(reply, 'url', { value: location.origin + '/api/state' });
              resolve(reply);
            }; })
          : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`typeof window.__finishPendingCheck === 'function'`), "check is pending");
      await form.escape();
      await form.open();
      expect(await client.eval<boolean>(`document.body.innerText.includes('A credential check is still running')`)).toBe(true);
      await client.eval(`window.__finishPendingCheck()`);
      await waitFor(() => client.eval<boolean>(`!document.body.innerText.includes('A credential check is still running')`), "pending warning clears on response");
      expect(await client.eval<boolean>(`document.body.innerText.includes('Attempt 1 may still take effect')`)).toBe(true);
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "keeps an unknown check warning after reopening (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 640);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "check action appears");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? Promise.reject(new Error('Synthetic transport failure')) : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`document.body.innerText.includes('Check did not return.')`), "unknown check warning");
      expect(await client.eval<boolean>(`document.querySelector('[data-add-credential-check]')?.disabled === true`)).toBe(true);
      await form.escape();
      await form.open();
      expect(await client.eval<boolean>(`document.body.innerText.includes('Checking again could overlap recovery.')`)).toBe(true);
      expect(await form.read(form.name)).toBe("example handle");
      expect(await form.read(form.value)).toBe("example value");
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "drops a credential check after the draft changes (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 640);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "initial Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "check action appears");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? new Promise((resolve) => { window.__resolveCredentialCheck = () => {
              const reply = new Response(JSON.stringify({ status: { daemonRunning: true }, handles: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } });
              Object.defineProperty(reply, 'url', { value: location.origin + '/api/state' });
              resolve(reply);
            }; })
          : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`typeof window.__resolveCredentialCheck === 'function'`), "check is pending");
      await form.enter(form.name, "changed draft");
      await client.eval(`window.__resolveCredentialCheck()`);
      await client.eval(`new Promise((resolve) => setTimeout(resolve, 0))`);
      expect(await client.eval<boolean>(`document.body.innerText.includes('Matching label')`)).toBe(false);
      expect(await form.read(form.name)).toBe("changed draft");
      expect(await form.read(form.value)).toBe("example value");
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "keeps and discards a draft with keyboard confirmation (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 200);
      const form = credentialFixtureControls(client, nativeShell);
      const discard = `${form.dialog} [data-slot=dialog-footer] button:not([data-add-credential-create])`;
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await client.eval(`document.querySelector(${JSON.stringify(discard)}).focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`document.activeElement?.textContent === "Keep draft"`), "focus Keep draft");
      await pressCredentialKey(client, "Escape", 27);
      await waitFor(() => form.focused(discard), "Escape returns to discard action");
      expect(await form.read(form.name)).toBe("example handle");
      expect(await form.read(form.value)).toBe("example value");
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-slot=alert-dialog-content]'))`), "discard confirmation");
      await client.eval(`document.querySelector('[data-slot=alert-dialog-action]').focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => form.focused(form.name), "discard returns focus to name");
      expect(await form.read(form.name)).toBe("");
      expect(await form.read(form.value)).toBe("");
      expect(fixture.posts).toHaveLength(0);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "guards Add credential same-task submits and echoed errors (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 320);
      const form = credentialFixtureControls(client, nativeShell);
      const marker = "SYNTHETIC-CREATE-" + "ZX".repeat(18);
      const value = `  \t${marker}\n\nsynthetic café \t\n`;
      const reason = "Credential helper status 17. Unlock the user keyring. " +
        Array.from({ length: 10 }, (_, index) => `Synthetic provider diagnostic ${index + 1}.`).join(" ");
      await form.open();
      await form.enter(form.name, "synthetic double submit");
      await form.enter(form.value, value);
      const beforeCommit = await client.eval<boolean>(`(() => {
        const submit = document.querySelector('${form.create}');
        submit.click();
        const enabledBeforeSecond = !submit.disabled;
        submit.click();
        return enabledBeforeSecond;
      })()`);
      expect(beforeCommit).toBe(true);
      await waitFor(() => fixture.posts.length > 0, "intercept same-task Create");
      const legacyError = `${reason} Input: ${value.trim()}`;
      await fixture.reply(fixture.posts[0]!.id, 503, { error: legacyError });
      await waitFor(() => client.eval<boolean>(`document.querySelector('[data-sonner-toast] [data-title]')
        ?.textContent === ${JSON.stringify(legacyError)}`), "unmodified legacy diagnostic");
      expect((await form.read(form.value)) === value).toBe(true);
      expect(fixture.posts).toHaveLength(1);
      expect(await client.eval<string>(`document.querySelector('${form.dialog} [role=alert]')?.textContent`)).toBe("Save unconfirmed");
      await form.escape();
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  const transportFault = process.env.SGW_TOAST_PROBE_TRANSPORT;
  const toastExposureCases = [false, true].flatMap((nativeShell) => {
    if (transportFault) {
      return [200, 640].map((height) => ({ nativeShell, height, state: "active", size: 12 }));
    }
    if (process.env.SGW_TOAST_PROBE_FALLBACK) {
      return [200, 640].flatMap((height) => ["active", "closed", "reopened"].flatMap((state) =>
        [12, 4096].map((size) => ({ nativeShell, height, state, size }))));
    }
    if (process.env.SGW_TOAST_PROBE_BOUNDARY) {
      return ["active", "reopened"].flatMap((state) =>
        [12, 100, 156, 220, 300].map((size) => ({ nativeShell, height: 640, state, size })));
    }
    return [200, 640].flatMap((height) =>
      ["active", "closed", "reopened"].map((state) => ({ nativeShell, height, state, size: 4096 })));
  });

  it.each(toastExposureCases)(
    "compares viewport and AX toast exposure (native=$nativeShell, height=$height, state=$state, size=$size)",
    async ({ nativeShell, height, state, size }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      const visualSample = "Example provider detail";
      const value = "Example visual sample " + "x".repeat(size);
      const fallback = !!process.env.SGW_TOAST_PROBE_FALLBACK;
      const diagnostic = transportFault === "abort" ? "Failed to fetch"
        : transportFault === "malformed" ? "HTTP 503"
        : fallback ? "Provider status 17. Unlock the user keyring."
        : "Provider status 17. Input excerpt: " + visualSample;
      await form.open();
      await form.enter(form.name, "synthetic toast exposure");
      await form.enter(form.value, value);
      await client.eval(`document.querySelector('${form.create}').click()`);
      await waitFor(() => fixture.posts.length === 1, "Create POST");
      expect(fixture.posts[0]!.body === JSON.stringify({
        name: "synthetic toast exposure", type: "api-token", allowedCommands: [], value, backend: "keychain"
      })).toBe(true);
      if (state !== "active") await form.escape();
      if (state === "reopened") {
        await form.open();
        await form.enter(form.name, "synthetic newer opening");
        await form.enter(form.value, value + "new");
      }
      if (state !== "closed") {
        await client.eval(`document.querySelector(${JSON.stringify(form.name)}).focus()`);
        expect(await form.focused(form.name)).toBe(true);
      }

      const title = "[data-sonner-toast] [data-title]";
      await client.eval(`(() => {
        const style = document.createElement("style");
        style.textContent = "* { caret-color: transparent !important; }";
        document.head.append(style);
        if (${fallback && state !== "closed"}) {
          document.querySelector('[data-slot="dialog-overlay"]').style.setProperty("backdrop-filter", "none", "important");
        }
        window.syntheticToastAt = null;
        new MutationObserver(() => {
          if (window.syntheticToastAt === null && document.querySelector('${title}')) {
            window.syntheticToastAt = performance.now();
          }
        }).observe(document.body, { subtree: true, childList: true });
      })()`);
      if (fallback && state !== "closed") {
        await waitFor(() => client.eval<boolean>(`getComputedStyle(document.querySelector('[data-slot="dialog-overlay"]')).backdropFilter === "none"`), "optional backdrop filter disabled");
      }
      const bounds = () => client.eval<{ top: number; height: number } | null>(`(() => {
        const rect = document.querySelector('${form.dialog}')?.getBoundingClientRect();
        return rect ? { top: rect.top, height: rect.height } : null;
      })()`);
      const beforeBounds = await bounds();
      const releasedAt = await client.eval<number>("performance.now()");
      const requestId = fixture.posts[0]!.id;
      if (transportFault === "abort") {
        await client.send("Fetch.failRequest", { requestId, errorReason: "Failed" });
      } else if (transportFault === "malformed") {
        await client.send("Fetch.fulfillRequest", {
          requestId,
          responseCode: 503,
          responseHeaders: [{ name: "Content-Type", value: "application/json" }],
          body: Buffer.from("SYNTHETIC-INVALID-JSON").toString("base64")
        });
      } else {
        await fixture.reply(requestId, 503, { error: diagnostic });
      }
      await waitFor(() => client.eval<boolean>(`document.querySelector('${title}')?.textContent === ${JSON.stringify(diagnostic)}`), "one immediate legacy toast");
      await delay(500);
      const { nodes } = await client.send("Accessibility.getFullAXTree") as {
        nodes: Array<{ ignored: boolean; role?: { value?: string }; name?: { value?: string }; description?: { value?: string } }>;
      };
      const scene = await client.eval<{
        toastCount: number; elapsed: number; inlineText: string | null; coveredByDialog: boolean;
        inlineUnoccluded: boolean;
        dialogBottom: number | null;
        toastAriaHidden: boolean; clip: { x: number; y: number; width: number; height: number; scale: number };
      }>(`(() => {
        const text = document.querySelector('${title}');
        const modal = document.querySelector('${form.dialog}');
        const range = document.createRange();
        range.selectNodeContents(text);
        const rect = range.getBoundingClientRect();
        const { left, top, right, bottom } = rect;
        const x = Math.max(0, Math.floor(left));
        const y = Math.max(0, Math.floor(top));
        const inline = modal?.querySelector('[role=alert]');
        const inlineRect = inline?.getBoundingClientRect();
        const inlineUnoccluded = !!inlineRect && inlineRect.top >= 0 && inlineRect.bottom <= innerHeight
          && inline.contains(document.elementFromPoint(inlineRect.x + inlineRect.width / 2, inlineRect.y + inlineRect.height / 2));
        return {
          toastCount: document.querySelectorAll('${title}').length,
          elapsed: window.syntheticToastAt - ${releasedAt},
          inlineText: inline?.textContent ?? null,
          inlineUnoccluded,
          coveredByDialog: !!modal?.contains(document.elementFromPoint((left + right) / 2, (top + bottom) / 2)),
          dialogBottom: modal?.getBoundingClientRect().bottom ?? null,
          toastAriaHidden: !!text.closest('[aria-hidden="true"]'),
          clip: { x, y, width: Math.min(innerWidth, Math.ceil(right)) - x,
            height: Math.min(innerHeight, Math.ceil(bottom)) - y, scale: 1 }
        };
      })()`);
      expect(scene.toastCount).toBe(1);
      expect(scene.elapsed).toBeLessThan(500);
      expect(scene.inlineText?.includes(visualSample) ?? false).toBe(false);
      if (state !== "closed") expect(await form.focused(form.name)).toBe(true);
      const rawAX = nodes.some((node) => !node.ignored && node.name?.value?.includes(diagnostic));
      const alertAX = nodes.some((node) => !node.ignored && node.role?.value === "alert");
      const dialogDescription = nodes.find((node) => !node.ignored && node.role?.value === "dialog")?.description?.value ?? null;
      const afterBounds = await bounds();
      if (scene.inlineText !== null) {
        expect(scene.inlineUnoccluded).toBe(true);
        expect(alertAX).toBe(true);
        expect(afterBounds).toEqual(beforeBounds);
      }
      if (state !== "closed") {
        expect(dialogDescription).toBe("The value is sent only to the local s-gw daemon and stored using the configured local backend.");
      }
      const take = async (clip?: typeof scene.clip) => {
        const result = await client.send("Page.captureScreenshot", { format: "png", ...(clip ? { clip } : {}) }) as { data: string };
        return result.data;
      };
      const visible = await take(scene.clip);
      await client.eval(`document.querySelector('${title}').style.visibility = "hidden"`);
      const textHidden = await take(scene.clip);
      await client.eval(`document.querySelector('${title}').style.removeProperty("visibility")`);
      const restored = await take(scene.clip);
      expect(restored).toBe(visible);
      const key = `${nativeShell ? "compact" : "regular"}-${height}-${state}${size === 4096 ? "" : "-" + size}`;
      const paintProof = { ...scene, beforeBounds, afterBounds, rawAX, alertAX, dialogDescription, rawPaint: visible !== textHidden };
      if (probeRoot) {
        writeFileSync(path.join(probeRoot, key + ".json"), JSON.stringify(paintProof, null, 2) + "\n");
        writeFileSync(path.join(probeRoot, key + ".png"), Buffer.from(await take(), "base64"));
        writeFileSync(path.join(probeRoot, key + "-text.png"), Buffer.from(visible, "base64"));
        writeFileSync(path.join(probeRoot, key + "-text-hidden.png"), Buffer.from(textHidden, "base64"));
      }
      if (fallback && size === 12 && state === "closed" && height === 640) {
        await waitFor(() => client.eval<boolean>(
          `!document.querySelector('${title}') || document.querySelector('[data-sonner-toast]')?.getAttribute('data-removed') === 'true'`
        ), "legacy toast expires");
        const lifetime = await client.eval<number>("performance.now() - window.syntheticToastAt");
        if (probeRoot) writeFileSync(path.join(probeRoot, key + "-lifetime.txt"), String(lifetime) + "\n");
      }
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it("adds and completely removes display-only demo data from the native menu", async () => {
    running = await startConsoleServer({ port: 0 });
    const url = new URL("overview", running.url);
    url.searchParams.set("native-shell", "1");
    const launched = await launchChrome(url.toString());
    cdp = launched.cdp;

    await waitFor(() => cdp!.eval<boolean>("Boolean(window.SGW_CONSOLE_LIVE)"), "live console flag");
    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector("[data-native-more-actions]"))'),
      "native more actions"
    );
    await clickElement(cdp, "[data-native-more-actions]");
    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector("[data-demo-data-toggle]"))'),
      "demo data menu item"
    );
    await clickElement(cdp, "[data-demo-data-toggle]");

    await waitFor(
      () => cdp!.eval<boolean>(`localStorage.getItem("sgw.demo-data") === "1" && document.body.innerText.includes("Demo")`),
      "demo data"
    );
    await cdp.eval('history.pushState({}, "", "/policies?native-shell=1"); window.dispatchEvent(new PopStateEvent("popstate"))');
    await waitFor(
      () => cdp!.eval<boolean>('document.querySelectorAll("[data-policy-row]").length === 17'),
      "demo policies"
    );
    expect(await cdp.eval<boolean>('Array.from(document.querySelectorAll("[data-policy-row] button")).every((button) => button.disabled)')).toBe(true);

    await clickElement(cdp, "[data-native-more-actions]");
    await waitFor(
      () => cdp!.eval<boolean>('document.querySelector("[data-demo-data-toggle]")?.innerText.includes("Remove demo data")'),
      "remove demo data menu item"
    );
    await clickElement(cdp, "[data-demo-data-toggle]");
    await waitFor(
      () => cdp!.eval<boolean>('localStorage.getItem("sgw.demo-data") === null && document.querySelectorAll("[data-policy-row]").length === 0'),
      "removed demo data"
    );
  }, 45_000);

  it("expands a policy without changing its hardened edit path", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "policy-detail-browser-passphrase";
    running = await startConsoleServer({ port: 0 });
    const policy = await api<{ id: string }>("api/approval/policies", {
      name: "Detailed SSH policy",
      decision: "ask",
      priority: 7,
      agents: ["Codex"],
      actionKinds: ["ssh_session"],
      commands: ["ssh"],
      sshTargets: ["git@github.com"],
      sshPorts: [2222]
    });
    const launched = await launchChrome(new URL("policies", running.url).toString());
    cdp = launched.cdp;

    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-policy-expand="${policy.id}"]'))`),
      "policy detail control"
    );
    await clickElement(cdp, `[data-policy-expand="${policy.id}"]`);
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-policy-detail="${policy.id}"]'))`),
      "expanded policy detail"
    );
    const detail = await cdp.eval<string>(`document.querySelector('[data-policy-detail="${policy.id}"]').innerText`);
    expect(detail).toContain("Evaluation order");
    expect(detail).toContain("git@github.com");
    expect(detail).toContain("2222");

    await clickElement(cdp, `[data-policy-edit="${policy.id}"]`);
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))"),
      "policy editor"
    );
    expect(await cdp.eval<boolean>(`Boolean(document.querySelector('[data-policy-detail="${policy.id}"]'))`)).toBe(true);
  }, 45_000);

  it("shows a release notification from the public update feed", async () => {
    const installer = process.platform === "darwin"
      ? "s-gw-0.1.1-macos.dmg"
      : process.platform === "win32" ? "s-gw-0.1.1-windows.zip" : "s-gw-0.1.1.tgz";
    const checker = new ReleaseChecker({
      cachePath: path.join(tmpHome, "update.json"),
      currentVersion: "0.1.0",
      enabled: true,
      fetcher: async () => new Response(JSON.stringify([{
        tag_name: "v0.1.1",
        html_url: "https://github.com/sgateway/s-gw/releases/tag/v0.1.1",
        draft: false,
        prerelease: false,
        published_at: "2026-07-04T00:00:00.000Z",
        assets: [
          { name: installer, state: "uploaded" },
          { name: `${installer}.sha256`, state: "uploaded" }
        ]
      }]), { status: 200 })
    });
    await checker.check(true);
    running = await startConsoleServer({ port: 0, updateChecker: checker });
    const launched = await launchChrome(new URL("overview", running.url).toString());
    cdp = launched.cdp;

    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-update-banner]'))"),
      "update banner"
    );
    const banner = await cdp.eval<{ text: string; href: string }>(`(() => {
      const root = document.querySelector('[data-update-banner]');
      return { text: root.innerText, href: root.querySelector('a').href };
    })()`);
    expect(banner.text).toContain("s-gw 0.1.1 is available");
    expect(banner.href).toBe("https://github.com/sgateway/s-gw/releases/tag/v0.1.1");
  }, 45_000);

  it("opens actionable agent configuration and copies the MCP snippet", async () => {
    const binDir = path.join(tmpHome, "bin");
    mkdirSync(binDir, { recursive: true });
    const codexPath = path.join(binDir, "codex");
    writeFileSync(codexPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    chmodSync(codexPath, 0o755);
    const mcpPath = path.join(binDir, "s-gw-mcp");
    writeFileSync(mcpPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    chmodSync(mcpPath, 0o755);
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: binDir });
    const launched = await launchChrome(new URL("agents", running.url).toString());
    cdp = launched.cdp;

    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector(\'[data-agent-mcp="codex"]\'))'),
      "Codex MCP action"
    );
    const actionPoint = await cdp.eval<{ x: number; y: number }>(`(() => {
      const rect = document.querySelector('[data-agent-mcp="codex"]').getBoundingClientRect();
      return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    })()`);
    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });

    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector(\'[data-agent-detail="codex"]\'))'),
      "Codex configuration sheet"
    );
    await waitFor(
      () => cdp!.eval<boolean>(`Array.from(document.querySelector('[data-agent-detail="codex"]').getAnimations({ subtree: true }))
        .every((animation) => animation.playState === 'finished')`),
      "Codex sheet animation"
    );
    const detailText = await cdp.eval<string>('document.querySelector(\'[data-agent-detail="codex"]\').innerText');
    expect(detailText).toContain("[mcp_servers.s-gw]");
    expect(detailText).toContain("s-gw run codex");
    expect(detailText).toContain("CodeGuard integration");
    expect(detailText).toContain("Connect");
    await cdp.eval('document.querySelector(\'[data-agent-install="codex"]\').click()');
    await waitFor(async () => {
      const state = await api<{ agents: Array<{ id: string; integration: { state: string } }> }>("api/state");
      return state.agents.find((agent) => agent.id === "codex")?.integration.state === "installed";
    }, "Codex managed installation");
    await waitFor(
      () => cdp!.eval<boolean>('!document.querySelector(\'[data-agent-detail="codex"]\')'),
      "Codex sheet closes after install"
    );
    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });
    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector(\'[data-agent-uninstall="codex"]\'))'),
      "Codex managed uninstall action"
    );
    await cdp.eval(`(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async (value) => { window.__sgwCopiedSnippet = value; } }
      });
    })()`);

    await cdp.eval('document.querySelector("[data-copy-agent-snippet]").click()');
    await waitFor(
      () => cdp!.eval<boolean>('document.body.innerText.includes("MCP snippet copied")'),
      "MCP snippet copied toast"
    );
  }, 45_000);

  it("loads the shadcn console, shows readiness, and collapses repeated approve clicks to one POST", async () => {
    running = await startConsoleServer({ port: 0 });
    const launched = await launchChrome(new URL("overview", running.url).toString());
    cdp = launched.cdp;

    await waitFor(() => cdp!.eval<boolean>("Boolean(window.SGW_CONSOLE_LIVE)"), "live console flag");
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-readiness-banner]'))"),
      "readiness banner"
    );
    const readiness = await cdp.eval<string>("document.querySelector('[data-readiness-banner]').innerText");
    expect(readiness).toMatch(/s-gw setup/);

    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-browser",
      type: "api-token",
      value: "react-browser-secret-value-1234567890",
      injectEnv: "SGW_REACT_BROWSER_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_BROWSER_TOKEN",
      reason: "Codex React browser e2e"
    });
    expect(request.state).toBe("pending");

    await cdp.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length > 0 && document.body.innerText.includes('Codex')"),
      "request row"
    );
    await cdp.eval("document.querySelector('tbody tr').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${request.id}"]'))`),
      "approval sheet button"
    );
    await cdp.eval(`(function () {
      var btn = document.querySelector('[data-approve="${request.id}"]');
      for (var i = 0; i < 3; i++) {
        btn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      }
      return true;
    })()`);

    await waitFor(async () => {
      const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
      return state.requests.find((item) => item.id === request.id)?.state === "approved";
    }, "request approved");
    expect(launched.approvePostCount()).toBe(1);
  }, 45_000);

  it("creates a scoped policy from the approval sheet without widening access", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser scoped policy passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-scoped-policy",
      type: "api-token",
      value: "react-scoped-policy-secret-value-1234567890",
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('scoped policy')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: repoRoot,
      reason: "Scoped policy browser e2e",
      agentName: "Codex"
    });
    expect(request.state).toBe("pending");

    const launched = await launchChrome(new URL("approvals", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length > 0"),
      "scoped policy request row"
    );
    await cdp.eval("document.querySelector('tbody tr').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${request.id}"]'))`),
      "scoped policy approval sheet"
    );
    await cdp.eval(`(() => {
      const button = [...document.querySelectorAll('button')]
        .find((item) => item.textContent?.trim().startsWith('Allow for'));
      button?.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      return Boolean(button);
    })()`);
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve-policy="${request.id}"]'))`),
      "scoped policy approval action"
    );
    await clickElement(cdp, `[data-approve-policy="${request.id}"]`);

    await waitFor(async () => {
      const state = await api<{
        requests: Array<{ id: string; state: string }>;
        approvalPolicyRules: Array<unknown>;
      }>("api/state");
      return state.requests.find((item) => item.id === request.id)?.state === "approved"
        && state.approvalPolicyRules.length === 1;
    }, "scoped policy approval");

    const state = await api<{
      approvalPolicyRules: Array<{
        id: string;
        decision: string;
        conditions: {
          handles?: string[];
          agents?: string[];
          actionKinds?: string[];
          commands?: string[];
          injectEnvs?: string[];
          workingDirs?: string[];
        };
      }>;
    }>("api/state");
    const rule = state.approvalPolicyRules[0];
    expect(rule).toBeDefined();
    if (!rule) {
      throw new Error("Expected the approval sheet to create one scoped policy rule.");
    }
    expect(rule.decision).toBe("allow");
    expect(rule.conditions).toMatchObject({
      handles: [created.handle],
      agents: ["codex"],
      actionKinds: ["env_command"],
      commands: [process.execPath],
      injectEnvs: ["SGW_REACT_SCOPED_POLICY_TOKEN"],
      workingDirs: [repoRoot]
    });

    const matchingRequest = await api<{
      state: string;
      approvalSource?: string;
      approvalPolicyRuleId?: string;
    }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('matching scope')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: repoRoot,
      reason: "Matching scoped policy browser e2e",
      agentName: "Codex"
    });
    expect(matchingRequest).toMatchObject({
      state: "approved",
      approvalSource: "policy",
      approvalPolicyRuleId: rule.id
    });

    const differentAgent = await api<{ state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('different agent')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: repoRoot,
      reason: "Different agent scoped policy browser e2e",
      agentName: "Claude"
    });
    expect(differentAgent.state).toBe("pending");

    const differentDirectory = await api<{ state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('different directory')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: path.join(repoRoot, "other-directory"),
      reason: "Different directory scoped policy browser e2e",
      agentName: "Codex"
    });
    expect(differentDirectory.state).toBe("pending");

    await cdp.send("Page.navigate", { url: new URL("policies", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-policy-edit="${rule.id}"]'))`),
      "scoped policy edit action"
    );
    await clickElement(cdp, `[data-policy-edit="${rule.id}"]`);
    await waitFor(
      () => cdp!.eval<boolean>("document.body.innerText.includes('Exact credential bindings')"),
      "exact binding editor notice"
    );
    const lockedFields = await cdp.eval<{ credentialsLocked: boolean; envLocked: boolean }>(`(() => {
      const dialog = document.querySelector('[role="dialog"]');
      return {
        credentialsLocked: Boolean(dialog?.querySelector('[aria-label="Policy credentials"]')?.disabled),
        envLocked: Boolean(dialog?.querySelector('[aria-label="Policy environment variables"]')?.disabled)
      };
    })()`);
    expect(lockedFields).toEqual({ credentialsLocked: true, envLocked: true });

    expect(launched.approvePostCount()).toBe(0);
  }, 45_000);

  it("closes an approval sheet when another surface already approved the request", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser stale approval passphrase";
    running = await startConsoleServer({ port: 0 });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "browser-stale-approval",
      type: "api-token",
      value: "browser-stale-approval-secret-value-1234567890",
      injectEnv: "SGW_BROWSER_STALE_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "0"],
      injectEnv: "SGW_BROWSER_STALE_TOKEN",
      reason: "Codex stale approval browser e2e"
    });
    expect(request.state).toBe("pending");

    const launched = await launchChrome(new URL("approvals", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length > 0"),
      "pending request row"
    );
    await cdp.eval("document.querySelector('tbody tr').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${request.id}"]'))`),
      "approval sheet button"
    );

    await api(`api/requests/${request.id}/approve`, {});
    await cdp.eval(`document.querySelector('[data-approve="${request.id}"]').click()`);

    await waitFor(
      () => cdp!.eval<boolean>(`!document.querySelector('[data-approve="${request.id}"]')`),
      "stale approval sheet closes"
    );
    const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
    expect(state.requests.find((item) => item.id === request.id)?.state).toBe("approved");
  }, 45_000);

  it("renders a real d3 Sankey chart and opens a shadcn Sheet for flow drill-in", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-sankey",
      type: "api-token",
      value: "react-sankey-secret-value-1234567890",
      injectEnv: "SGW_REACT_SANKEY_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_SANKEY_TOKEN",
      reason: "Codex React sankey"
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "2"],
      injectEnv: "SGW_REACT_SANKEY_TOKEN",
      reason: "Claude React sankey"
    });

    const ssh = await api<{ handle: string }>("api/secrets", {
      name: "react-sankey-ssh",
      type: "private-key",
      provider: "ssh",
      value: "react-sankey-ssh-private-key-value-1234567890",
      injectEnv: "SGW_REACT_SSH_KEY",
      allowedCommands: ["/usr/bin/ssh"]
    });
    const sshTargets = ["ubuntu@web-01.internal", "ubuntu@web-02.internal", "ec2-user@db-01.internal"];
    for (const target of sshTargets) {
      await api("api/requests", {
        handle: ssh.handle,
        command: "/usr/bin/ssh",
        args: [target],
        injectEnv: "SGW_REACT_SSH_KEY",
        reason: `Codex SSH access to ${target}`
      });
    }

    const launched = await launchChrome(new URL("usage-flow", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelector('[data-sankey]')?.getAttribute('data-engine') === 'd3-sankey'"),
      "d3 sankey"
    );

    const chart = await cdp.eval<{
      headings: string[];
      headingAnchors: string[];
      headingBounds: Array<{ left: number; right: number; text: string }>;
      links: number;
      nodes: number;
      rawSecretVisible: boolean;
      rows: number;
      svgBounds: { left: number; right: number };
    }>(`({
      headings: [...document.querySelectorAll('.sankey-heading')].map((node) => node.textContent),
      headingAnchors: [...document.querySelectorAll('.sankey-heading')].map((node) => node.getAttribute('text-anchor') || 'start'),
      headingBounds: [...document.querySelectorAll('.sankey-heading')].map((node) => {
        const rect = node.getBoundingClientRect();
        return { left: rect.left, right: rect.right, text: node.textContent };
      }),
      links: document.querySelectorAll('.sankey-link').length,
      nodes: document.querySelectorAll('.sankey-node').length,
      rawSecretVisible: document.body.innerText.includes('react-sankey-secret-value'),
      rows: document.querySelectorAll('tbody tr').length,
      svgBounds: (() => {
        const rect = document.querySelector('[data-sankey]').getBoundingClientRect();
        return { left: rect.left, right: rect.right };
      })()
    })`);
    expect(chart.headings).toEqual(["Agent", "Authentication type", "Target type"]);
    expect(chart.headingAnchors).toEqual(["start", "middle", "end"]);
    expect(chart.headingBounds[2].right).toBeLessThanOrEqual(chart.svgBounds.right);
    expect(chart.links).toBeGreaterThanOrEqual(2);
    expect(chart.nodes).toBeGreaterThanOrEqual(3);
    expect(chart.rows).toBeGreaterThanOrEqual(2);
    expect(chart.rawSecretVisible).toBe(false);

    await cdp.eval("document.querySelector('[data-flow-node=\"auth:ssh-private-key\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-slot=\"sheet-title\"]'))"),
      "flow sheet"
    );
    const sheetTitle = await cdp.eval<string>("document.querySelector('[data-slot=\"sheet-title\"]').textContent");
    expect(sheetTitle).toBe("SSH private key");
    const detail = await cdp.eval<{
      hasShadcnHandle: boolean;
      handleX: number;
      handleY: number;
      handleHeight: number;
      panelWidth: number;
      sheetWidth: number;
      entryCount: number;
      entryText: string;
    }>(`(() => {
      const handle = document.querySelector('[data-flow-detail-resize][data-slot="resizable-handle"]');
      const panel = document.querySelector('[data-flow-detail-panel]');
      const sheet = document.querySelector('[data-flow-detail-sheet]');
      const handleRect = handle?.getBoundingClientRect();
      const panelRect = panel?.getBoundingClientRect();
      const sheetRect = sheet?.getBoundingClientRect();
      return {
        hasShadcnHandle: Boolean(handle?.querySelector('div')),
        handleX: Math.round((handleRect?.left || 0) + (handleRect?.width || 0) / 2),
        handleY: Math.round((handleRect?.top || 0) + (handleRect?.height || 0) / 2),
        handleHeight: Math.round(handleRect?.height || 0),
        panelWidth: Math.round(panelRect?.width || 0),
        sheetWidth: Math.round(sheetRect?.width || 0),
        entryCount: document.querySelectorAll('[data-flow-entry]').length,
        entryText: document.querySelector('[data-flow-entries]')?.textContent || ''
      };
    })()`);
    expect(detail.hasShadcnHandle).toBe(true);
    expect(detail.handleHeight).toBeGreaterThan(500);
    expect(detail.panelWidth).toBeGreaterThan(450);
    expect(detail.sheetWidth).toBeGreaterThan(detail.panelWidth);
    expect(detail.entryCount).toBe(sshTargets.length);
    for (const target of sshTargets) expect(detail.entryText).toContain(target);

    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: detail.handleX, y: detail.handleY, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: detail.handleX - 120, y: detail.handleY, button: "left", buttons: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: detail.handleX - 120, y: detail.handleY, button: "left", clickCount: 1 });
    await waitFor(
      () => cdp!.eval<boolean>(`document.querySelector('[data-flow-detail-panel]').getBoundingClientRect().width > ${detail.panelWidth + 60}`),
      "resized flow sheet"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-slot=\"sheet-title\"]')?.textContent || ''")).toBe("SSH private key");

    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: 20, y: 300, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: 20, y: 300, button: "left", clickCount: 1 });
    await waitFor(
      () => cdp!.eval<boolean>("!document.querySelector('[data-slot=\"sheet-title\"]')"),
      "flow sheet dismissed outside"
    );
    expect(await cdp.eval<string>("location.pathname")).toBe("/usage-flow");
  }, 45_000);

  it("fits recent activity rows to the available panel height", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-recent-activity",
      type: "api-token",
      value: "react-recent-activity-secret-value-1234567890",
      injectEnv: "SGW_REACT_ACTIVITY_TOKEN",
      allowedCommands: [process.execPath]
    });
    for (let index = 0; index < 14; index++) {
      await api("api/requests", {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", String(index)],
        injectEnv: "SGW_REACT_ACTIVITY_TOKEN",
        reason: `Codex adaptive activity ${index}`
      });
    }

    const launched = await launchChrome(new URL("overview", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-recent-activity-list] [data-overview-event-row]').length > 0"),
      "recent activity rows"
    );

    const resizeActivityPanel = async (height: number) => {
      await cdp!.eval(`(() => {
        const panel = document.querySelector('[data-recent-activity]')?.closest('.react-grid-item');
        if (!panel) return false;
        panel.style.height = '${height}px';
        return true;
      })()`);
      await waitFor(
        () => cdp!.eval<boolean>(`(() => {
          const list = document.querySelector('[data-recent-activity-list]');
          if (!list) return false;
          const panel = list.closest('.react-grid-item');
          const total = Number(list.getAttribute('data-total-rows'));
          const expected = Math.min(total, Math.max(1, Math.floor((list.getBoundingClientRect().height - 38) / 44)));
          const settled = Math.abs(panel.getBoundingClientRect().height - ${height}) < 2;
          return settled && Number(list.getAttribute('data-visible-rows')) === expected;
        })()`),
        `recent activity at ${height}px`
      );
      return cdp!.eval<{ availableHeight: number; contentHeight: number; detailCards: number; hasOldCompactRows: boolean; rows: number }>(`(() => {
        const list = document.querySelector('[data-recent-activity-list]');
        return {
          availableHeight: list.getBoundingClientRect().height,
          contentHeight: list.firstElementChild.getBoundingClientRect().height,
          detailCards: list.querySelectorAll('.sgw-event-flow-card').length,
          hasOldCompactRows: Boolean(list.querySelector('[data-activity-flow]')),
          rows: list.querySelectorAll('[data-overview-event-row]').length
        };
      })()`);
    };

    const shortPanel = await resizeActivityPanel(360);
    const tallPanel = await resizeActivityPanel(620);
    expect(tallPanel.rows).toBeGreaterThan(shortPanel.rows);
    expect(shortPanel.detailCards).toBe(0);
    expect(tallPanel.detailCards).toBe(0);
    expect(shortPanel.hasOldCompactRows).toBe(false);
    expect(tallPanel.hasOldCompactRows).toBe(false);
    expect(await cdp.eval<string>("document.querySelector('.sgw-recent-event-head span')?.textContent || ''")).toBe("Source");
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[data-overview-event-row] > .sgw-event-source-cell .sgw-agent-icon'))")).toBe(true);
    const recentLayout = await cdp.eval<{ labels: string[]; widths: number[] }>(`(() => ({
      labels: [...document.querySelectorAll('[data-overview-event-row] .sgw-event-type-pill')].map((node) => node.textContent.trim()),
      widths: [...document.querySelectorAll('.sgw-recent-event-head > span')].map((node) => Math.round(node.getBoundingClientRect().width))
    }))()`);
    expect(recentLayout.labels.every((label) => /^\S+$/.test(label))).toBe(true);
    expect(recentLayout.widths[0]).toBeLessThan(recentLayout.widths[3]);
    expect(recentLayout.widths[1]).toBeLessThan(recentLayout.widths[2]);
    expect(shortPanel.contentHeight).toBeLessThanOrEqual(shortPanel.availableHeight + 1);
    expect(tallPanel.contentHeight).toBeLessThanOrEqual(tallPanel.availableHeight + 1);
  }, 45_000);

  it("keeps native-shell navigation and activity surfaces readable in light mode", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser light theme passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-light-theme",
      type: "api-token",
      value: "react-light-theme-secret-value-1234567890",
      injectEnv: "SGW_REACT_LIGHT_THEME_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_LIGHT_THEME_TOKEN",
      reason: "Codex light theme regression"
    });

    const launched = await launchChrome(new URL("overview?native-shell=1", running.url).toString());
    cdp = launched.cdp;
    await cdp.eval("localStorage.setItem('sgw.theme', 'light'); location.reload()");
    await waitFor(
      () => cdp!.eval<boolean>("document.documentElement.classList.contains('light') && Boolean(document.querySelector('[data-recent-activity-list]'))"),
      "light overview"
    );

    const overviewTheme = await cdp.eval<{
      navText: number[][];
      recentBackground: number[];
      recentHeadText: number[];
      recentText: number[];
      recentStatusText: number[];
    }>(`(() => {
      const channels = (value) => (value.match(/[\\d.]+/g) || []).slice(0, 3).map(Number);
      const inactiveNav = [...document.querySelectorAll('.sgw-sidebar-nav-button')]
        .filter((node) => node.getAttribute('data-active') !== 'true');
      const recent = document.querySelector('.sgw-recent-event-list');
      const row = document.querySelector('[data-overview-event-row]');
      return {
        navText: inactiveNav.map((node) => channels(getComputedStyle(node).color)),
        recentBackground: channels(getComputedStyle(recent).backgroundColor),
        recentHeadText: channels(getComputedStyle(document.querySelector('.sgw-recent-event-head')).color),
        recentText: channels(getComputedStyle(row).color),
        recentStatusText: channels(getComputedStyle(row.querySelector('.sgw-event-status')).color)
      };
    })()`);
    expect(overviewTheme.navText.length).toBeGreaterThan(0);
    expect(overviewTheme.navText.every((color) => Math.max(...color) < 100)).toBe(true);
    expect(Math.min(...overviewTheme.recentBackground)).toBeGreaterThan(230);
    expect(Math.max(...overviewTheme.recentHeadText)).toBeLessThan(100);
    expect(Math.max(...overviewTheme.recentText)).toBeLessThan(100);
    expect(Math.max(...overviewTheme.recentStatusText)).toBeLessThan(210);

    await cdp.send("Page.navigate", { url: new URL("activity?native-shell=1", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>("document.documentElement.classList.contains('light') && Boolean(document.querySelector('[data-event-log-card] .sgw-event-flow-card'))"),
      "light activity"
    );
    const activityTheme = await cdp.eval<{
      cardBackground: number[];
      detailBackground: number[];
      detailCardBackground: number[];
      detailTitle: number[];
      queryBackground: number[];
      rowText: number[];
      rowStatusText: number[];
    }>(`(() => {
      const channels = (value) => (value.match(/[\\d.]+/g) || []).slice(0, 3).map(Number);
      return {
        cardBackground: channels(getComputedStyle(document.querySelector('[data-event-log-card]')).backgroundColor),
        detailBackground: channels(getComputedStyle(document.querySelector('.sgw-event-detail-stage')).backgroundColor),
        detailCardBackground: channels(getComputedStyle(document.querySelector('.sgw-event-flow-card')).backgroundColor),
        detailTitle: channels(getComputedStyle(document.querySelector('.sgw-event-flow-title')).color),
        queryBackground: channels(getComputedStyle(document.querySelector('.sgw-event-query')).backgroundColor),
        rowText: channels(getComputedStyle(document.querySelector('[data-event-row]')).color),
        rowStatusText: channels(getComputedStyle(document.querySelector('[data-event-row] .sgw-event-status')).color)
      };
    })()`);
    expect(Math.min(...activityTheme.cardBackground)).toBeGreaterThan(230);
    expect(Math.min(...activityTheme.detailBackground)).toBeGreaterThan(230);
    expect(Math.min(...activityTheme.detailCardBackground)).toBeGreaterThan(230);
    expect(Math.max(...activityTheme.detailTitle)).toBeLessThan(100);
    expect(Math.min(...activityTheme.queryBackground)).toBeGreaterThan(230);
    expect(Math.max(...activityTheme.rowText)).toBeLessThan(100);
    expect(Math.max(...activityTheme.rowStatusText)).toBeLessThan(210);
  }, 45_000);

  it("uses a compact settings switcher and saves readable duration choices", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser settings passphrase";
    running = await startConsoleServer({ port: 0 });

    await api("api/approval", { mode: "per-transaction", durationMs: 42 * 60 * 1000 });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-settings-grant",
      type: "api-token",
      value: "react-settings-secret-value-1234567890",
      injectEnv: "SGW_REACT_SETTINGS_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_SETTINGS_TOKEN",
      reason: "Codex settings reusable grant",
      agentName: "Codex"
    });
    await api(`api/requests/${request.id}/approve`, {
      mode: "timed-session",
      durationMs: 15 * 60 * 1000,
      agentScope: "any-agent"
    });

    const launched = await launchChrome(new URL("settings?native-shell=1", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"approvals\"]'))"),
      "settings approval panel"
    );

    const desktop = await cdp.eval<{
      durationDisabled: boolean;
      nav: { bottom: number; height: number; left: number; width: number };
      panel: { left: number; top: number; width: number };
      rawMillisecondsVisible: boolean;
      selected: string[];
      tabTops: number[];
      tabs: number;
      warning: string;
    }>(`(() => {
      const nav = document.querySelector('[data-settings-nav]').getBoundingClientRect();
      const panelNode = document.querySelector('[data-settings-panel="approvals"]');
      const panel = panelNode.getBoundingClientRect();
      const tabs = [...document.querySelectorAll('[data-settings-tab]')];
      return {
        durationDisabled: document.querySelector('[data-settings-duration]').disabled,
        nav: { bottom: nav.bottom, height: nav.height, left: nav.left, width: nav.width },
        panel: { left: panel.left, top: panel.top, width: panel.width },
        rawMillisecondsVisible: document.body.innerText.includes(String(42 * 60 * 1000)),
        selected: tabs.filter((tab) => tab.getAttribute('aria-selected') === 'true').map((tab) => tab.getAttribute('data-settings-tab')),
        tabTops: tabs.map((tab) => Math.round(tab.getBoundingClientRect().top)),
        tabs: tabs.length,
        warning: panelNode.querySelector('[data-slot="card-footer"]').innerText
      };
    })()`);
    expect(desktop.tabs).toBe(3);
    expect(new Set(desktop.tabTops).size).toBe(1);
    expect(desktop.nav.height).toBeLessThan(100);
    expect(desktop.panel.top).toBeGreaterThan(desktop.nav.bottom);
    expect(Math.abs(desktop.panel.left - desktop.nav.left)).toBeLessThan(2);
    expect(Math.abs(desktop.panel.width - desktop.nav.width)).toBeLessThan(2);
    expect(desktop.durationDisabled).toBe(true);
    expect(desktop.rawMillisecondsVisible).toBe(false);
    expect(desktop.selected).toEqual(["approvals"]);
    expect(desktop.warning).toContain("Saving clears 1 active reusable grant");

    await clickElement(cdp, '[data-settings-tab="grants"]');
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"grants\"]'))"),
      "settings grants panel"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-settings-tab=\"grants\"]').getAttribute('aria-selected')")).toBe("true");
    const grantsText = await cdp.eval<string>("document.querySelector('[data-settings-panel=\"grants\"]').innerText");
    expect(grantsText).toContain("1 active");
    expect(grantsText).toContain("Reuse for a time window");

    await clickElement(cdp, '[data-settings-tab="about"]');
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"about\"]'))"),
      "settings about panel"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-settings-panel=\"about\"]').innerText")).toContain("Store location");

    await clickElement(cdp, '[data-settings-tab="approvals"]');
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"approvals\"]'))"),
      "settings approval panel restored"
    );
    await chooseSelectOption(cdp, "[data-settings-mode]", "Reuse for a time window");
    await waitFor(
      () => cdp!.eval<boolean>("!document.querySelector('[data-settings-duration]').disabled"),
      "settings duration enabled"
    );
    await chooseSelectOption(cdp, "[data-settings-duration]", "1 hour");
    await chooseSelectOption(cdp, "[data-settings-duration]", "Current setting · 42 minutes");
    expect(await cdp.eval<string>("document.querySelector('[data-settings-duration]').innerText.trim()")).toBe("Current setting · 42 minutes");
    await chooseSelectOption(cdp, "[data-settings-duration]", "1 hour");
    await chooseSelectOption(cdp, "[data-settings-mode]", "Reuse for this login session");
    expect(await cdp.eval<boolean>("document.querySelector('[data-settings-duration]').disabled")).toBe(true);
    expect(await cdp.eval<string>("document.querySelector('[data-settings-duration]').innerText.trim()")).toBe("1 hour");
    await chooseSelectOption(cdp, "[data-settings-mode]", "Reuse for a time window");
    expect(await cdp.eval<boolean>("document.querySelector('[data-settings-duration]').disabled")).toBe(false);
    expect(await cdp.eval<string>("document.querySelector('[data-settings-duration]').innerText.trim()")).toBe("1 hour");

    await clickElement(cdp, "[data-settings-save]");
    await waitFor(async () => {
      const saved = await api<{
        approvalGrants: unknown[];
        approvalSettings: { durationMs: number; mode: string };
      }>("api/state");
      return saved.approvalSettings.mode === "timed-session"
        && saved.approvalSettings.durationMs === 60 * 60 * 1000
        && saved.approvalGrants.length === 0;
    }, "settings saved");

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 1,
      mobile: false
    });
    await waitFor(
      () => cdp!.eval<boolean>("document.documentElement.clientWidth === 390"),
      "settings mobile viewport"
    );
    const mobile = await cdp.eval<{ descriptionsHidden: boolean; navHeight: number; overflow: number; tabTops: number[] }>(`(() => {
      const nav = document.querySelector('[data-settings-nav]');
      const tabs = [...document.querySelectorAll('[data-settings-tab]')];
      const descriptions = tabs.map((tab) => tab.querySelector('.text-xs'));
      return {
        descriptionsHidden: descriptions.every((node) => getComputedStyle(node).display === 'none'),
        navHeight: nav.getBoundingClientRect().height,
        overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        tabTops: tabs.map((tab) => Math.round(tab.getBoundingClientRect().top))
      };
    })()`);
    expect(new Set(mobile.tabTops).size).toBe(1);
    expect(mobile.navHeight).toBeLessThan(130);
    expect(mobile.descriptionsHidden).toBe(true);
    expect(mobile.overflow).toBeLessThanOrEqual(1);
  }, 45_000);

  it("sorts, searches, and filters activity and audit columns", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-event-controls",
      type: "api-token",
      value: "react-event-controls-secret-value-1234567890",
      injectEnv: "SGW_REACT_EVENT_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_EVENT_TOKEN",
      reason: "Activity controls alpha",
      agentName: "Codex"
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "2"],
      injectEnv: "SGW_REACT_EVENT_TOKEN",
      reason: "Activity controls beta",
      agentName: "Claude"
    });

    const launched = await launchChrome(new URL("activity", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-event-row]').length >= 2"),
      "activity event rows"
    );

    const activityTable = await cdp.eval<{
      firstHeader: string;
      firstCellHasIcon: boolean;
      sortButtons: number;
    }>(`(() => ({
      firstHeader: document.querySelector('[data-sort-column]')?.textContent?.trim() || '',
      firstCellHasIcon: Boolean(document.querySelector('[data-event-row] td:first-child .sgw-agent-icon')),
      sortButtons: document.querySelectorAll('[data-sort-column]').length
    }))()`);
    expect(activityTable.firstHeader).toContain("Source");
    expect(activityTable.firstCellHasIcon).toBe(true);
    expect(activityTable.sortButtons).toBe(8);

    await setEventSearch(cdp, "Claude");
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const rows = [...document.querySelectorAll('[data-event-row]')];
        return rows.length > 0 && rows.every((row) => row.querySelector('td')?.textContent?.includes('Claude'));
      })()`),
      "activity global search"
    );
    await setEventSearch(cdp, "");

    await cdp.eval("document.querySelector('.sgw-event-filter-button').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-event-filter-row]'))"), "activity filter row");
    await cdp.eval(`(() => {
      const input = document.querySelector('[data-event-filter-row] input');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(input, 'Codex');
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const apply = [...document.querySelectorAll('[data-event-filter-row] button')].find((button) => button.textContent.includes('Apply filter'));
      apply.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    })()`);
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const rows = [...document.querySelectorAll('[data-event-row]')];
        return rows.length > 0 && rows.every((row) => row.querySelector('td')?.textContent?.includes('Codex'));
      })()`),
      "activity source filter"
    );
    await cdp.eval("document.querySelector('.sgw-event-reset').dispatchEvent(new MouseEvent('click', { bubbles: true }))");

    await cdp.eval("document.querySelector('[data-sort-column=\"source\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    expect(await cdp.eval<string>("document.querySelector('[data-sort-column=\"source\"]').closest('th').getAttribute('aria-sort')")).toBe("ascending");
    await cdp.eval("document.querySelector('[data-sort-column=\"source\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    expect(await cdp.eval<string>("document.querySelector('[data-sort-column=\"source\"]').closest('th').getAttribute('aria-sort')")).toBe("descending");

    await cdp.send("Page.navigate", { url: new URL("audit", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-event-row]').length >= 2"),
      "audit event rows"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-sort-column]')?.textContent?.trim() || ''")).toContain("Event type");
    await cdp.eval("document.querySelector('.sgw-event-filter-button').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-event-filter-row]'))"), "audit filter row");
    await cdp.eval(`(() => {
      const input = document.querySelector('[data-event-filter-row] input');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(input, 'Request');
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const apply = [...document.querySelectorAll('[data-event-filter-row] button')].find((button) => button.textContent.includes('Apply filter'));
      apply.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    })()`);
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const rows = [...document.querySelectorAll('[data-event-row]')];
        return rows.length > 0 && rows.every((row) => row.querySelector('td')?.textContent?.includes('Request'));
      })()`),
      "audit event type filter"
    );
  }, 45_000);

  it("shows newest credentials first and supports credential search and sorting", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    await api("api/secrets", {
      name: "Alpha older credential",
      type: "api-token",
      value: "alpha-credential-value-1234567890",
      injectEnv: "SGW_ALPHA_TOKEN",
      allowedCommands: [process.execPath]
    });
    await delay(10);
    await api("api/secrets", {
      name: "Zulu newest credential",
      type: "api-token",
      value: "zulu-credential-value-1234567890",
      injectEnv: "SGW_ZULU_TOKEN",
      allowedCommands: [process.execPath]
    });

    const launched = await launchChrome(new URL("credentials", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-credential-row]').length === 2"),
      "credential rows"
    );

    expect(await cdp.eval<string>("document.querySelector('[data-credential-sort=\"updated\"]').closest('th').getAttribute('aria-sort')")).toBe("descending");
    expect(await firstCredentialName(cdp)).toBe("Zulu newest credential");

    await setCredentialSearch(cdp, "Alpha");
    await waitFor(
      async () => (await credentialNames(cdp!)).join(",") === "Alpha older credential",
      "credential search"
    );
    await setCredentialSearch(cdp, "");
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-credential-row]').length === 2"),
      "cleared credential search"
    );

    await cdp.eval("document.querySelector('[data-credential-sort=\"name\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(async () => (await firstCredentialName(cdp!)) === "Alpha older credential", "ascending credential name sort");
    expect(await cdp.eval<string>("document.querySelector('[data-credential-sort=\"name\"]').closest('th').getAttribute('aria-sort')")).toBe("ascending");

    await cdp.eval("document.querySelector('[data-credential-sort=\"name\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(async () => (await firstCredentialName(cdp!)) === "Zulu newest credential", "descending credential name sort");
    expect(await cdp.eval<string>("document.querySelector('[data-credential-sort=\"name\"]').closest('th').getAttribute('aria-sort')")).toBe("descending");
  }, 45_000);

  it("uses one policy status control and toggles its state", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    await api("api/approval/policies", {
      name: "Single status control",
      enabled: true,
      priority: 10,
      decision: "ask",
      agents: ["Codex"]
    });

    const launched = await launchChrome(new URL("policies", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-policy-status]').length === 1"),
      "policy status control"
    );

    const enabledState = await cdp.eval<{ checked: string | null; icons: number; switches: number; text: string }>(`(() => {
      const control = document.querySelector('[data-policy-status]');
      return {
        checked: control.getAttribute('aria-checked'),
        icons: control.querySelectorAll('svg').length,
        switches: document.querySelectorAll('[data-slot="switch"]').length,
        text: control.textContent.trim()
      };
    })()`);
    expect(enabledState).toEqual({ checked: "true", icons: 1, switches: 0, text: "Enabled" });

    await cdp.eval("document.querySelector('[data-policy-status]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(async () => {
      const state = await api<{ approvalPolicyRules: Array<{ enabled: boolean }> }>("api/state");
      return state.approvalPolicyRules[0]?.enabled === false;
    }, "disabled policy state");
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const control = document.querySelector('[data-policy-status]');
        return control?.getAttribute('aria-checked') === 'false' && control.textContent.trim() === 'Disabled';
      })()`),
      "disabled policy control"
    );
  }, 45_000);

  it("serves the compact menubar React route", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-menubar",
      type: "api-token",
      value: "react-menubar-secret-value-1234567890",
      injectEnv: "SGW_REACT_MENUBAR_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_MENUBAR_TOKEN",
      reason: "Codex React menubar"
    });
    expect(request.state).toBe("pending");

    const launched = await launchChrome(new URL("menubar", running.url).toString());
    cdp = launched.cdp;
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('Approval queue')"), "menubar route");

    const text = await cdp.eval<string>("document.body.innerText");
    expect(text).toContain("Pending");
    expect(text).toContain("Handles");
    expect(text).toContain("Agents");

    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-menubar-approve="${request.id}"]'))`),
      "menubar approve button"
    );
    await cdp.eval(`(function () {
      var btn = document.querySelector('[data-menubar-approve="${request.id}"]');
      for (var i = 0; i < 3; i++) {
        btn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      }
      return true;
    })()`);

    await waitFor(async () => {
      const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
      return state.requests.find((item) => item.id === request.id)?.state === "approved";
    }, "menubar request approved");
    expect(launched.approvePostCount()).toBe(1);
  }, 30_000);
});

async function launchChrome(url: string, browserArgs: string[] = []): Promise<{ cdp: Cdp; approvePostCount: () => number }> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await launchChromeOnce(url, browserArgs);
    } catch (error) {
      lastError = error;
      await stopChrome();
      if (attempt === 0) {
        await rm(profileDir, { recursive: true, force: true }).catch(() => {});
        profileDir = await mkdtemp(path.join(os.tmpdir(), "sgw-react-chrome-"));
      }
    }
  }

  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

async function launchChromeOnce(url: string, browserArgs: string[]): Promise<{ cdp: Cdp; approvePostCount: () => number }> {
  chrome = spawn(
    chromePath as string,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-port=0",
      "--window-size=1500,950",
      `--user-data-dir=${profileDir}`,
      ...(process.platform === "darwin" ? ["--use-mock-keychain"] : []),
      ...browserArgs,
      "about:blank"
    ],
    { stdio: ["ignore", "ignore", "pipe"] }
  );

  const wsUrl = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout waiting for DevTools endpoint")), 30_000);
    let buf = "";
    chrome!.stderr?.on("data", (chunk: Buffer) => {
      buf += chunk.toString();
      const match = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    chrome!.on("exit", () => {
      clearTimeout(timer);
      reject(new Error("chrome exited before announcing DevTools endpoint"));
    });
  });

  const httpBase = wsUrl.replace(/^ws:\/\/([^/]+)\/.*$/, "http://$1");
  let target: { type: string; webSocketDebuggerUrl?: string } | undefined;
  await waitFor(async () => {
    const list = (await fetch(`${httpBase}/json`).then((r) => r.json()).catch(() => [])) as Array<{
      type: string;
      webSocketDebuggerUrl?: string;
    }>;
    target = list.find((item) => item.type === "page" && item.webSocketDebuggerUrl);
    return Boolean(target);
  }, "chrome page target");

  const client = await Cdp.attach(target!.webSocketDebuggerUrl as string);
  try {
    await sendCdpSetup(client, "Page.enable");
    await sendCdpSetup(client, "Runtime.enable");
    await sendCdpSetup(client, "Network.enable");
    await sendCdpSetup(client, "Page.navigate", { url });
  } catch (error) {
    client.dispose();
    throw error;
  }

  let approvePosts = 0;
  client.on((msg) => {
    if (msg.method === "Network.requestWillBeSent") {
      const req = msg.params.request as { method: string; url: string };
      if (req.method === "POST" && /\/api\/requests\/[^/]+\/approve$/.test(req.url)) {
        approvePosts++;
      }
    }
  });

  return { cdp: client, approvePostCount: () => approvePosts };
}

async function pressCredentialKey(client: Cdp, key: string, windowsVirtualKeyCode: number): Promise<void> {
  const event = { key, code: key, windowsVirtualKeyCode };
  await client.send("Input.dispatchKeyEvent", key === "Enter"
    ? { ...event, type: "keyDown", text: "\r", unmodifiedText: "\r" }
    : { ...event, type: "rawKeyDown" });
  await client.send("Input.dispatchKeyEvent", { ...event, type: "keyUp" });
}

async function launchAddCredentialChrome(): Promise<Cdp> {
  cdp = (await launchChrome("about:blank", [
    "--disable-background-networking",
    "--disable-component-update",
    "--disk-cache-size=1048576",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost"
  ])).cdp;
  return cdp;
}

function credentialFixtureControls(client: Cdp, nativeShell: boolean) {
  const trigger = nativeShell ? ".sgw-native-action-add" : ".sgw-topbar [data-slot=dialog-trigger]";
  const dialog = "[data-slot=dialog-content]";
  const name = `${dialog} input[placeholder="Name"]`;
  const value = `${dialog} textarea[placeholder="Credential value"]`;
  const create = `${dialog} [data-add-credential-create]`;
  const focused = (selector: string) => client.eval<boolean>(
    `document.activeElement === document.querySelector(${JSON.stringify(selector)})`
  );
  return {
    dialog, name, value, create, focused,
    disabled: () => client.eval<boolean | undefined>(`document.querySelector('${create}')?.disabled`),
    read: (selector: string) => client.eval<string | undefined>(`document.querySelector(${JSON.stringify(selector)})?.value`),
    inlineAlert: () => client.eval<boolean>(`Boolean(document.querySelector('${dialog} [role=alert]'))`),
    async open() {
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${trigger}'))`), "Add credential trigger");
      await client.eval(`document.querySelector('${trigger}').focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => focused(name), "focus Name after Add credential");
    },
    async enter(selector: string, text: string) {
      await client.eval(`(() => {
        const field = document.querySelector(${JSON.stringify(selector)});
        field.focus();
        field.select();
      })()`);
      await client.send("Input.insertText", { text });
    },
    async submit() {
      await client.eval(`document.querySelector('${create}').focus()`);
      await pressCredentialKey(client, "Enter", 13);
    },
    async escape() {
      await pressCredentialKey(client, "Escape", 27);
      await waitFor(() => focused(trigger), "focus returns after Escape");
    }
  };
}

async function mockAddCredentialConsole(client: Cdp, nativeShell: boolean, height: number) {
  const origin = "http://credential-dialog.test";
  const build = path.join(repoRoot, "dist/console-ui");
  const assetTypes: Record<string, string> = {
    js: "text/javascript", css: "text/css", woff2: "font/woff2", png: "image/png", svg: "image/svg+xml"
  };
  const posts: Array<{ id: string; body?: string }> = [];
  const unexpected: string[] = [];
  let refreshes = 0;
  const fulfill = (requestId: string, responseCode: number, contentType: string, body: Buffer) =>
    client.send("Fetch.fulfillRequest", {
      requestId,
      responseCode,
      responseHeaders: [{ name: "Content-Type", value: contentType }],
      body: body.toString("base64")
    });
  const reply = (requestId: string, status: number, body: unknown) =>
    fulfill(requestId, status, "application/json", Buffer.from(JSON.stringify(body)));

  await client.send("Emulation.setDeviceMetricsOverride", { width: 320, height, deviceScaleFactor: 1, mobile: false });
  await client.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await client.send("Page.addScriptToEvaluateOnNewDocument", { source: `
    window.SGW_CONSOLE_LIVE = true;
    // Keep the state GET count specific to the initial load and the submit's refresh.
    const setInterval = window.setInterval.bind(window);
    window.setInterval = (callback, delay, ...args) =>
      delay === 5000 ? 0 : setInterval(callback, delay, ...args);
  ` });
  await client.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
  client.on((message) => {
    if (message.method !== "Fetch.requestPaused") return;
    const { requestId, request } = message.params as {
      requestId: string;
      request: { method: string; url: string; postData?: string };
    };
    const url = new URL(request.url);
    void (async () => {
      if (url.origin === origin && url.pathname === "/api/secrets" && request.method === "POST") {
        posts.push({ id: requestId, body: request.postData });
        return;
      }
      if (url.origin === origin && request.method === "GET") {
        if (url.pathname === "/api/state") {
          await reply(requestId, 200, sampleState);
          refreshes++;
          return;
        }
        if (url.pathname === "/favicon.ico") {
          await fulfill(requestId, 204, "image/x-icon", Buffer.alloc(0));
          return;
        }
        if (url.pathname === "/credentials") {
          await fulfill(requestId, 200, "text/html", readFileSync(path.join(build, "index.html")));
          return;
        }
        const asset = /^\/assets\/[\w.-]+\.(js|css|woff2|png|svg)$/.exec(url.pathname);
        if (asset) {
          await fulfill(requestId, 200, assetTypes[asset[1]!]!, readFileSync(path.join(build, url.pathname)));
          return;
        }
      }
      unexpected.push(`${request.method} ${url.origin}${url.pathname}`);
      await client.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
    })().catch((error: unknown) => unexpected.push(String(error)));
  });
  await client.send("Page.navigate", { url: `${origin}/credentials${nativeShell ? "?native-shell=1" : ""}` });
  return { posts, unexpected, reply, get refreshes() { return refreshes; } };
}

async function sendCdpSetup(
  client: Cdp,
  method: string,
  params: Record<string, unknown> = {}
): Promise<unknown> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      client.send(method, params),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 8_000);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function stopChrome(): Promise<void> {
  const runningChrome = chrome;
  chrome = undefined;
  if (!runningChrome || runningChrome.exitCode !== null) return;

  const exited = new Promise<void>((resolve) => runningChrome.once("exit", () => resolve()));
  runningChrome.kill("SIGKILL");
  await Promise.race([exited, delay(3000)]);
}

async function api<T = unknown>(pathName: string, body?: unknown): Promise<T> {
  const response = await fetch(new URL(pathName, running!.url).toString(), {
    method: body === undefined ? "GET" : "POST",
    headers: {
      "Content-Type": "application/json",
      "X-SGW-Console-Token": running!.token
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error((payload as { error?: string }).error || `HTTP ${response.status}`);
  }
  return payload as T;
}

async function clickElement(client: Cdp, selector: string): Promise<void> {
  const point = await client.eval<{ x: number; y: number }>(`(() => {
    const target = document.querySelector(${JSON.stringify(selector)});
    // a click outside a scrolled dialog lands on the overlay and closes it
    target.scrollIntoView({ block: "nearest" });
    const rect = target.getBoundingClientRect();
    return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
  })()`);
  await client.send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x: point.x,
    y: point.y,
    button: "left",
    clickCount: 1
  });
  await client.send("Input.dispatchMouseEvent", {
    type: "mouseReleased",
    x: point.x,
    y: point.y,
    button: "left",
    clickCount: 1
  });
}

async function chooseSelectOption(client: Cdp, triggerSelector: string, label: string): Promise<void> {
  await clickElement(client, triggerSelector);

  await waitFor(
    () => client.eval<boolean>(`[...document.querySelectorAll('[role="option"]')]
      .some((option) => option.textContent.trim() === ${JSON.stringify(label)})`),
    `select option ${label}`
  );
  const optionPoint = await client.eval<{ x: number; y: number }>(`(() => {
    const option = [...document.querySelectorAll('[role="option"]')]
      .find((node) => node.textContent.trim() === ${JSON.stringify(label)});
    const rect = option.getBoundingClientRect();
    return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
  })()`);
  await client.send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x: optionPoint.x,
    y: optionPoint.y,
    button: "left",
    clickCount: 1
  });
  await client.send("Input.dispatchMouseEvent", {
    type: "mouseReleased",
    x: optionPoint.x,
    y: optionPoint.y,
    button: "left",
    clickCount: 1
  });
  await waitFor(
    () => client.eval<boolean>(`document.querySelector(${JSON.stringify(triggerSelector)}).innerText.trim() === ${JSON.stringify(label)}`),
    `selected ${label}`
  );
}

async function setEventSearch(client: Cdp, value: string): Promise<void> {
  await client.eval(`(() => {
    const input = document.querySelector('input[placeholder="Search every column"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
}

async function setCredentialSearch(client: Cdp, value: string): Promise<void> {
  await client.eval(`(() => {
    const input = document.querySelector('input[placeholder="Search credentials"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
}

async function credentialNames(client: Cdp): Promise<string[]> {
  return client.eval<string[]>("[...document.querySelectorAll('[data-credential-name]')].map((node) => node.textContent.trim())");
}

async function firstCredentialName(client: Cdp): Promise<string> {
  return client.eval<string>("document.querySelector('[data-credential-name]')?.textContent?.trim() || ''");
}

async function waitFor(cond: () => Promise<unknown> | unknown, label: string, ms = 12_000): Promise<void> {
  const start = performance.now();
  for (;;) {
    try {
      if (await cond()) return;
    } catch {
      // keep polling while Chrome and the local daemon settle
    }
    if (performance.now() - start > ms) throw new Error(`timeout waiting for ${label}`);
    await delay(60);
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown> & { request?: unknown };
  result?: unknown;
  error?: { message: string };
}

class Cdp {
  private nextId = 0;
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private readonly listeners: Array<(msg: CdpMessage) => void> = [];

  private constructor(private readonly ws: CdpSocket) {
    ws.onmessage = (event) => {
      const msg = JSON.parse(String(event.data)) as CdpMessage;
      if (msg.id && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id)!;
        this.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(msg.error.message));
        else entry.resolve(msg.result);
      } else if (msg.method) {
        for (const fn of this.listeners) fn(msg);
      }
    };
  }

  static async attach(wsUrl: string): Promise<Cdp> {
    const ws = await openSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error("failed to open CDP websocket"));
    });
    return new Cdp(ws);
  }

  send(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  on(fn: (msg: CdpMessage) => void): void {
    this.listeners.push(fn);
  }

  async eval<T = unknown>(expression: string): Promise<T> {
    const result = (await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true
    })) as { result: { value: T }; exceptionDetails?: { text: string } };
    if (result.exceptionDetails) throw new Error(`eval failed: ${result.exceptionDetails.text}`);
    return result.result.value;
  }

  dispose(): void {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

interface CdpSocket {
  onopen: (() => void) | null;
  onerror: (() => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  send(data: string): void;
  close(): void;
}

async function openSocket(wsUrl: string): Promise<CdpSocket> {
  if (globalThis.WebSocket) {
    return new globalThis.WebSocket(wsUrl) as CdpSocket;
  }

  const { WebSocket: NodeWebSocket } = await import("ws");
  return new NodeWebSocket(wsUrl) as CdpSocket;
}
