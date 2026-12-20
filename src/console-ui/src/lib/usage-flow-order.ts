import type { UsageFlowLink, UsageFlowNode } from "@/lib/types";

type Stage = UsageFlowNode["kind"];

const stages: Stage[] = ["agent", "auth", "target"];
const SWEEPS = 8;

export interface OrderedUsageFlow {
  nodes: UsageFlowNode[];
  links: UsageFlowLink[];
  columns: Record<Stage, string[]>;
}

// Catch-all buckets read better at the bottom no matter where their links go.
export function isCatchAllNode(node: Pick<UsageFlowNode, "label">): boolean {
  return /^(unknown|other)\b/i.test(node.label.trim());
}

// The order the chart used before: biggest first, then by name.
export function defaultColumns(nodes: UsageFlowNode[]): Record<Stage, string[]> {
  const columns: Record<Stage, string[]> = { agent: [], auth: [], target: [] };
  const sorted = [...nodes].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  for (const node of sorted) {
    if (!columns[node.kind]) continue;
    columns[node.kind].push(node.id);
  }
  for (const stage of stages) {
    columns[stage] = pinCatchAll(columns[stage], nodesById(nodes));
  }
  return columns;
}

export function weightedCrossings(columns: Record<Stage, string[]>, links: UsageFlowLink[]): number {
  let total = 0;
  for (let i = 0; i < stages.length - 1; i++) {
    total += layerCrossings(columns[stages[i]], columns[stages[i + 1]], links);
  }
  return total;
}

/**
 * Reorders nodes inside each column so links cross as little as possible.
 * Weighted barycenter sweeps (down then up), then adjacent swaps, keeping the
 * best ordering seen. Same input always gives the same output.
 */
export function orderUsageFlow(nodes: UsageFlowNode[], links: UsageFlowLink[]): OrderedUsageFlow {
  const byId = nodesById(nodes);
  const start = defaultColumns(nodes);
  let best = cloneColumns(start);
  let bestScore = weightedCrossings(best, links);
  let current = cloneColumns(start);

  for (let sweep = 0; sweep < SWEEPS && bestScore > 0; sweep++) {
    const downward = sweep % 2 === 0;
    if (downward) {
      for (let i = 1; i < stages.length; i++) {
        current[stages[i]] = reorderByNeighbours(current[stages[i]], current[stages[i - 1]], links, "incoming", byId);
      }
    } else {
      for (let i = stages.length - 2; i >= 0; i--) {
        current[stages[i]] = reorderByNeighbours(current[stages[i]], current[stages[i + 1]], links, "outgoing", byId);
      }
    }
    current = swapAdjacent(current, links, byId);

    const score = weightedCrossings(current, links);
    // strict "<" so a tie keeps the earlier (closer to default) order
    if (score < bestScore) {
      best = cloneColumns(current);
      bestScore = score;
    }
  }

  const orderedNodes: UsageFlowNode[] = [];
  for (const stage of stages) {
    for (const id of best[stage]) {
      const node = byId.get(id);
      if (node) orderedNodes.push(node);
    }
  }
  // Nodes with an unexpected kind are not part of any column; keep them anyway.
  for (const node of nodes) {
    if (!stages.includes(node.kind)) orderedNodes.push(node);
  }

  return { nodes: orderedNodes, links: [...links], columns: best };
}

function reorderByNeighbours(
  column: string[],
  fixed: string[],
  links: UsageFlowLink[],
  direction: "incoming" | "outgoing",
  byId: Map<string, UsageFlowNode>
): string[] {
  const fixedPos = positions(fixed);
  const sums = new Map<string, { weighted: number; total: number }>();
  for (const link of links) {
    const mine = direction === "incoming" ? link.target : link.source;
    const other = direction === "incoming" ? link.source : link.target;
    const otherPos = fixedPos.get(other);
    if (otherPos === undefined || link.value <= 0) continue;
    const acc = sums.get(mine) || { weighted: 0, total: 0 };
    acc.weighted += otherPos * link.value;
    acc.total += link.value;
    sums.set(mine, acc);
  }

  // Scale so an unlinked node keeps roughly its current slot.
  const scale = column.length > 1 && fixed.length > 1 ? (fixed.length - 1) / (column.length - 1) : 1;
  const keyed = column.map((id, index) => {
    const acc = sums.get(id);
    const bary = acc && acc.total > 0 ? acc.weighted / acc.total : index * scale;
    return { id, index, bary };
  });

  keyed.sort((a, b) => {
    if (a.bary !== b.bary) return a.bary - b.bary;
    if (a.index !== b.index) return a.index - b.index;
    return labelOf(byId, a.id).localeCompare(labelOf(byId, b.id));
  });

  return pinCatchAll(keyed.map((item) => item.id), byId);
}

function swapAdjacent(columns: Record<Stage, string[]>, links: UsageFlowLink[], byId: Map<string, UsageFlowNode>) {
  const next = cloneColumns(columns);
  let improved = true;
  let guard = 0;
  while (improved && guard < 50) {
    improved = false;
    guard++;
    for (const stage of stages) {
      const column = next[stage];
      for (let i = 0; i < column.length - 1; i++) {
        const a = byId.get(column[i]);
        const b = byId.get(column[i + 1]);
        if (!a || !b || isCatchAllNode(a) !== isCatchAllNode(b)) continue;
        const before = weightedCrossings(next, links);
        column[i] = b.id;
        column[i + 1] = a.id;
        if (weightedCrossings(next, links) < before) {
          improved = true;
          continue;
        }
        column[i] = a.id;
        column[i + 1] = b.id;
      }
    }
  }
  return next;
}

function layerCrossings(left: string[], right: string[], links: UsageFlowLink[]): number {
  const leftPos = positions(left);
  const rightPos = positions(right);
  const between: Array<{ s: number; t: number; w: number }> = [];
  for (const link of links) {
    const s = leftPos.get(link.source);
    const t = rightPos.get(link.target);
    if (s === undefined || t === undefined) continue;
    between.push({ s, t, w: link.value });
  }

  let total = 0;
  for (let i = 0; i < between.length; i++) {
    for (let j = i + 1; j < between.length; j++) {
      const a = between[i];
      const b = between[j];
      if ((a.s - b.s) * (a.t - b.t) < 0) total += a.w * b.w;
    }
  }
  return total;
}

function pinCatchAll(ids: string[], byId: Map<string, UsageFlowNode>): string[] {
  const regular: string[] = [];
  const tail: string[] = [];
  for (const id of ids) {
    const node = byId.get(id);
    if (node && isCatchAllNode(node)) tail.push(id);
    else regular.push(id);
  }
  return regular.concat(tail);
}

function positions(ids: string[]) {
  const map = new Map<string, number>();
  ids.forEach((id, index) => map.set(id, index));
  return map;
}

function nodesById(nodes: UsageFlowNode[]) {
  return new Map(nodes.map((node) => [node.id, node]));
}

function labelOf(byId: Map<string, UsageFlowNode>, id: string) {
  return byId.get(id)?.label || id;
}

function cloneColumns(columns: Record<Stage, string[]>): Record<Stage, string[]> {
  return { agent: [...columns.agent], auth: [...columns.auth], target: [...columns.target] };
}
