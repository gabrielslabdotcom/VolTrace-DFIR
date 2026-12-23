import type { TraceEdge, TraceGraph, TraceNode } from "../api";

export const NODE = { width: 216, height: 46 };
export type Placed = { node: TraceNode; x: number; y: number };
export type Layout = { nodes: Placed[]; edges: { edge: TraceEdge; from: Placed; to: Placed }[]; width: number; height: number };

const COLUMN = NODE.width + 64;
const ROW = NODE.height + 14;

export const isCandidate = (edge: TraceEdge) =>
  edge.confidenceClass === "candidate" || edge.derivation === "heuristic_path_match";

/** Every process, with children to the right of their parent. */
export function treeLayout(graph: TraceGraph, keep: (node: TraceNode) => boolean): Layout {
  const nodes = new Map(graph.nodes.filter((node) => node.kind === "process" && keep(node)).map((node) => [node.id, node]));
  const children = new Map<string, string[]>();
  const hasParent = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.kind !== "spawned" || edge.from === edge.to || !nodes.has(edge.from) || !nodes.has(edge.to) || hasParent.has(edge.to)) continue;
    children.set(edge.from, [...(children.get(edge.from) ?? []), edge.to]);
    hasParent.add(edge.to);
  }
  const placed = new Map<string, Placed>();
  let line = 0;
  const walk = (id: string, depth: number): number => {
    const spot: Placed = { node: nodes.get(id)!, x: depth * COLUMN, y: 0 };
    placed.set(id, spot);
    const lines = (children.get(id) ?? []).filter((child) => !placed.has(child)).map((child) => walk(child, depth + 1));
    const own = lines.length ? (lines[0] + lines[lines.length - 1]) / 2 : line++;
    spot.y = own * ROW;
    return own;
  };
  // Families first, so single processes do not break up the tree.
  const roots = [...nodes.keys()].filter((id) => !hasParent.has(id))
    .sort((a, b) => Number(children.has(b)) - Number(children.has(a)));
  for (const id of [...roots, ...nodes.keys()]) if (!placed.has(id)) walk(id, 0);
  return finish(graph, placed, (edge) => edge.kind === "spawned");
}

/** One node with everything it touches: sources on the left, targets on the right. */
export function neighbourLayout(graph: TraceGraph, seed: string, keep: (node: TraceNode) => boolean): Layout {
  const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
  const placed = new Map<string, Placed>();
  const centre = nodes.get(seed);
  if (!centre) return { nodes: [], edges: [], width: 0, height: 0 };
  const left: TraceNode[] = [];
  const right: TraceNode[] = [];
  const seen = new Set([seed]);
  for (const edge of graph.edges) {
    const other = edge.from === seed ? edge.to : edge.to === seed ? edge.from : null;
    const node = other && !seen.has(other) ? nodes.get(other) : undefined;
    if (!node || !keep(node)) continue;
    seen.add(node.id);
    (edge.to === seed ? left : right).push(node);
  }
  const column = (list: TraceNode[], x: number) => list
    .sort((a, b) => b.score - a.score)
    .forEach((node, at) => placed.set(node.id, { node, x, y: (at - (list.length - 1) / 2) * ROW }));
  column(left, 0);
  column(right, COLUMN * 2);
  placed.set(seed, { node: centre, x: COLUMN, y: 0 });
  const top = Math.min(...[...placed.values()].map((spot) => spot.y));
  for (const spot of placed.values()) spot.y -= top;
  return finish(graph, placed, (edge) => edge.from === seed || edge.to === seed);
}

function finish(graph: TraceGraph, placed: Map<string, Placed>, keep: (edge: TraceEdge) => boolean): Layout {
  const nodes = [...placed.values()];
  const edges = graph.edges.flatMap((edge) => {
    const from = placed.get(edge.from);
    const to = placed.get(edge.to);
    return from && to && from !== to && keep(edge) ? [{ edge, from, to }] : [];
  });
  return {
    nodes, edges,
    width: Math.max(0, ...nodes.map((spot) => spot.x)) + NODE.width,
    height: Math.max(0, ...nodes.map((spot) => spot.y)) + NODE.height,
  };
}
