import { describe, expect, it } from "vitest";
import {
  defaultColumns,
  orderUsageFlow,
  weightedCrossings
} from "../src/console-ui/src/lib/usage-flow-order.js";
import type { UsageFlowLink, UsageFlowNode } from "../src/console-ui/src/lib/types.js";

// Shaped like the tangled Overview chart: AWS access key is the biggest auth type
// and mostly goes to AWS API, but Local command is the biggest target, so the
// old count-based order put Local command above AWS API.
function tangledFixture(): { nodes: UsageFlowNode[]; links: UsageFlowLink[] } {
  const links: UsageFlowLink[] = [
    { source: "agent:Codex", target: "auth:aws-access-key", value: 40 },
    { source: "agent:Codex", target: "auth:ssh-private-key", value: 14 },
    { source: "agent:Codex", target: "auth:api-token", value: 18 },
    { source: "agent:Codex", target: "auth:github-token", value: 14 },
    { source: "agent:Claude", target: "auth:aws-access-key", value: 4 },
    { source: "agent:Claude", target: "auth:api-token", value: 6 },
    { source: "agent:Claude", target: "auth:github-token", value: 4 },
    { source: "agent:Cursor", target: "auth:credential-pair", value: 2 },
    { source: "agent:Claude Desktop", target: "auth:unknown-credential", value: 2 },
    { source: "agent:Codex", target: "auth:password", value: 2 },

    { source: "auth:aws-access-key", target: "target:aws-api", value: 30 },
    { source: "auth:aws-access-key", target: "target:local-command", value: 14 },
    { source: "auth:ssh-private-key", target: "target:ssh-server", value: 12 },
    { source: "auth:ssh-private-key", target: "target:local-command", value: 2 },
    { source: "auth:api-token", target: "target:local-command", value: 20 },
    { source: "auth:api-token", target: "target:web-api", value: 4 },
    { source: "auth:github-token", target: "target:github-repository", value: 16 },
    { source: "auth:github-token", target: "target:local-command", value: 2 },
    { source: "auth:credential-pair", target: "target:container-runtime", value: 2 },
    { source: "auth:password", target: "target:other-target", value: 2 },
    { source: "auth:unknown-credential", target: "target:local-command", value: 2 }
  ];

  const labels: Record<string, string> = {
    "agent:Codex": "Codex",
    "agent:Claude": "Claude",
    "agent:Cursor": "Cursor",
    "agent:Claude Desktop": "Claude Desktop",
    "auth:aws-access-key": "AWS access key",
    "auth:ssh-private-key": "SSH private key",
    "auth:api-token": "API token",
    "auth:github-token": "GitHub token",
    "auth:credential-pair": "Credential pair",
    "auth:password": "Password",
    "auth:unknown-credential": "Unknown credential",
    "target:local-command": "Local command",
    "target:aws-api": "AWS API",
    "target:github-repository": "GitHub repository",
    "target:ssh-server": "SSH server",
    "target:web-api": "Web API",
    "target:container-runtime": "Container runtime",
    "target:other-target": "Other target"
  };

  const counts = new Map<string, number>();
  for (const link of links) {
    if (link.source.startsWith("agent:")) counts.set(link.source, (counts.get(link.source) || 0) + link.value);
    counts.set(link.target, (counts.get(link.target) || 0) + link.value);
  }

  const nodes: UsageFlowNode[] = Object.keys(labels).map((id) => ({
    id,
    kind: id.split(":")[0] as UsageFlowNode["kind"],
    label: labels[id],
    count: counts.get(id) || 0
  }));
  return { nodes, links };
}

describe("usage flow node ordering", () => {
  it("reduces weighted crossings and lines AWS API up with AWS access key", () => {
    const { nodes, links } = tangledFixture();
    const before = defaultColumns(nodes);
    expect(before.target.indexOf("target:local-command")).toBeLessThan(before.target.indexOf("target:aws-api"));

    const ordered = orderUsageFlow(nodes, links);
    expect(weightedCrossings(ordered.columns, links)).toBeLessThan(weightedCrossings(before, links));

    // Each auth type lands on the same row as the target most of its flow goes to.
    const auth = ordered.columns.auth;
    const target = ordered.columns.target;
    expect(target.indexOf("target:aws-api")).toBe(auth.indexOf("auth:aws-access-key"));
    expect(target.indexOf("target:ssh-server")).toBe(auth.indexOf("auth:ssh-private-key"));
    expect(target.indexOf("target:github-repository")).toBe(auth.indexOf("auth:github-token"));
    expect(target.indexOf("target:aws-api")).toBeLessThan(target.indexOf("target:local-command"));
  });

  it("keeps catch-all buckets at the bottom of their column", () => {
    const { nodes, links } = tangledFixture();
    const ordered = orderUsageFlow(nodes, links);
    expect(ordered.columns.auth.at(-1)).toBe("auth:unknown-credential");
    expect(ordered.columns.target.at(-1)).toBe("target:other-target");
  });

  it("is deterministic and independent of input array order", () => {
    const { nodes, links } = tangledFixture();
    const first = orderUsageFlow(nodes, links);
    const second = orderUsageFlow(nodes, links);
    const shuffled = orderUsageFlow([...nodes].reverse(), [...links].reverse());
    expect(second.columns).toEqual(first.columns);
    expect(shuffled.columns).toEqual(first.columns);
  });

  it("preserves every node and link untouched", () => {
    const { nodes, links } = tangledFixture();
    const nodesCopy = structuredClone(nodes);
    const linksCopy = structuredClone(links);
    const ordered = orderUsageFlow(nodes, links);

    expect(ordered.nodes).toHaveLength(nodes.length);
    expect([...ordered.nodes].sort((a, b) => a.id.localeCompare(b.id))).toEqual(
      [...nodesCopy].sort((a, b) => a.id.localeCompare(b.id))
    );
    expect(ordered.links).toEqual(linksCopy);
    expect(nodes).toEqual(nodesCopy);
    expect(links).toEqual(linksCopy);
  });

  it("keeps the current order when nothing crosses, with name as the tie-break", () => {
    const nodes: UsageFlowNode[] = [
      { id: "agent:b", kind: "agent", label: "Beta", count: 2 },
      { id: "agent:a", kind: "agent", label: "Alpha", count: 2 },
      { id: "auth:x", kind: "auth", label: "X key", count: 2 },
      { id: "auth:y", kind: "auth", label: "Y key", count: 2 },
      { id: "target:p", kind: "target", label: "P", count: 2 },
      { id: "target:q", kind: "target", label: "Q", count: 2 }
    ];
    const links: UsageFlowLink[] = [
      { source: "agent:a", target: "auth:x", value: 2 },
      { source: "agent:b", target: "auth:y", value: 2 },
      { source: "auth:x", target: "target:p", value: 2 },
      { source: "auth:y", target: "target:q", value: 2 }
    ];
    const ordered = orderUsageFlow(nodes, links);
    expect(ordered.columns).toEqual({
      agent: ["agent:a", "agent:b"],
      auth: ["auth:x", "auth:y"],
      target: ["target:p", "target:q"]
    });
    expect(weightedCrossings(ordered.columns, links)).toBe(0);
  });

  it("handles an empty flow", () => {
    const ordered = orderUsageFlow([], []);
    expect(ordered.nodes).toEqual([]);
    expect(ordered.columns).toEqual({ agent: [], auth: [], target: [] });
  });
});
