import { afterEach, describe, expect, it, vi } from "vitest";
import { checkCredentialLabel, credentialCheckState, subscribeCredentialCheck } from "../src/console-ui/src/lib/credential-check.js";

const origin = "http://credential-dialog.test";

function response(body: unknown, options: { status?: number; url?: string } = {}) {
  const result = new Response(JSON.stringify(body), {
    status: options.status ?? 200,
    headers: { "content-type": "application/json" }
  });
  Object.defineProperty(result, "url", { value: options.url ?? `${origin}/api/state` });
  return result;
}

function session() {
  const current = { SGW_CONSOLE_TOKEN: "synthetic-token", location: { origin } };
  vi.stubGlobal("window", current);
  return current;
}

afterEach(() => vi.unstubAllGlobals());

describe("credential recovery check", () => {
  it("does not fetch without a console token", async () => {
    const currentSession = session();
    currentSession.SGW_CONSOLE_TOKEN = "";
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expect(await checkCredentialLabel("example", () => true)).toBe("unresolved");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("returns only a label hint from a direct live state response", async () => {
    session();
    const fetchMock = vi.fn().mockImplementation(async () => response({
      status: { daemonRunning: true },
      handles: [{ handle: "handle-one", name: "example" }],
      audit: [{ unrelated: "not part of the result" }]
    }));
    vi.stubGlobal("fetch", fetchMock);

    expect(await checkCredentialLabel("example", () => true)).toBe("seen");
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock).toHaveBeenCalledWith("/api/state", {
      headers: { "X-SGW-Console-Token": "synthetic-token" }, cache: "no-store", redirect: "error"
    });
    expect(await checkCredentialLabel("different", () => true)).toBe("not-seen");
  });

  it("keeps unauthorized, redirected and malformed responses unresolved", async () => {
    session();
    const replies = [
      response({ error: "example" }, { status: 401 }),
      response({ status: { daemonRunning: true }, handles: [] }, { url: `${origin}/other` }),
      response({ status: { daemonRunning: true }, handles: [{}] }),
      response({ status: { daemonRunning: false }, handles: [{ handle: "h", name: "example" }] })
    ];
    vi.stubGlobal("fetch", vi.fn().mockImplementation(() => Promise.resolve(replies.shift())));
    for (let i = 0; i < 4; i++) expect(await checkCredentialLabel("example", () => true)).toBe("unresolved");
  });

  it("accepts an authenticated live label even when it resembles a sample label", async () => {
    session();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response({
      status: { daemonRunning: true },
      handles: [{ handle: "h", name: "example", source: "demo-data" }]
    })));
    expect(await checkCredentialLabel("example", () => true)).toBe("seen");
  });

  it("does not read a rejected response body", async () => {
    session();
    const rejected = response({ error: "example" }, { status: 403 });
    const read = vi.spyOn(rejected, "json");
    const cancel = vi.spyOn(rejected.body!, "cancel");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(rejected));
    expect(await checkCredentialLabel("example", () => true)).toBe("unresolved");
    expect(read).not.toHaveBeenCalled();
    expect(cancel).not.toHaveBeenCalled();
  });

  it("keeps a response-body failure unresolved without exposing its error", async () => {
    session();
    const broken = response({});
    vi.spyOn(broken, "json").mockRejectedValue(new Error("synthetic body failure"));
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(broken));
    expect(await checkCredentialLabel("example", () => true)).toBe("unresolved");
  });

  it("drops an invalidated or changed-session result", async () => {
    const currentSession = session();
    let resolve!: (value: Response) => void;
    vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((done) => { resolve = done; })));
    let current = true;
    const pending = checkCredentialLabel("example", () => current);
    current = false;
    const stale = response({ status: { daemonRunning: true }, handles: [] });
    const cancel = vi.spyOn(stale.body!, "cancel");
    resolve(stale);
    expect(await pending).toBe("unresolved");
    expect(cancel).not.toHaveBeenCalled();

    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => {
      currentSession.SGW_CONSOLE_TOKEN = "different-token";
      return response({ status: { daemonRunning: true }, handles: [] });
    }));
    expect(await checkCredentialLabel("example", () => true)).toBe("unresolved");
  });

  it("does not send overlapping checks from another caller", async () => {
    session();
    let resolve!: (value: Response) => void;
    const fetchMock = vi.fn().mockReturnValue(new Promise<Response>((done) => { resolve = done; }));
    vi.stubGlobal("fetch", fetchMock);
    const first = checkCredentialLabel("example", () => true);
    expect(await checkCredentialLabel("example", () => true)).toBe("busy");
    expect(fetchMock).toHaveBeenCalledOnce();
    resolve(response({ status: { daemonRunning: true }, handles: [] }));
    expect(await first).toBe("not-seen");
  });

  it("keeps a delayed response body in flight without aborting it", async () => {
    session();
    const delayed = response({});
    let finish!: (value: unknown) => void;
    const read = vi.spyOn(delayed, "json").mockImplementation(() => new Promise((resolve) => { finish = resolve; }));
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(delayed));
    const first = checkCredentialLabel("example", () => true);
    await vi.waitFor(() => expect(read).toHaveBeenCalledOnce());
    expect(await checkCredentialLabel("example", () => true)).toBe("busy");
    finish({ status: { daemonRunning: true }, handles: [] });
    expect(await first).toBe("not-seen");
  });

  it("exposes the current snapshot to a subscriber added after a check starts", async () => {
    session();
    let resolve!: (value: Response) => void;
    vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((done) => { resolve = done; })));
    const pending = checkCredentialLabel("example", () => true);
    expect(credentialCheckState()).toBe("pending");
    const observed: string[] = [];
    const unsubscribe = subscribeCredentialCheck(() => observed.push(credentialCheckState()));
    resolve(response({ status: { daemonRunning: true }, handles: [] }));
    expect(await pending).toBe("not-seen");
    expect(observed).toEqual(["ready"]);
    unsubscribe();
  });

  it("blocks another check after a transport outcome becomes unknown", async () => {
    session();
    const fetchMock = vi.fn().mockRejectedValue(new Error("synthetic transport failure"));
    vi.stubGlobal("fetch", fetchMock);
    expect(await checkCredentialLabel("example", () => true)).toBe("blocked");
    expect(await checkCredentialLabel("example", () => true)).toBe("blocked");
    expect(fetchMock).toHaveBeenCalledOnce();
  });
});
