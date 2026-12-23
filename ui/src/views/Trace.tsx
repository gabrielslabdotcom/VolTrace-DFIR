import { useEffect, useMemo, useRef, useState, type PointerEvent } from "react";
import type { Flag, TraceGraph, TraceNode, TraceState } from "../api";
import { Choice, Empty, sentence, worst } from "../components/ui";
import { count } from "../lib/format";
import { NODE, isCandidate, neighbourLayout, treeLayout, type Layout } from "../lib/graph";
import type { EvidenceIndex } from "./tables";

const KINDS: Record<string, string> = {
  process: "Process", injection: "Injection", loader: "Loader", connection: "Connection",
  persistence: "Autostart", console: "Console", file: "File", detection: "Tampering",
};
const EDGES: Record<string, string> = { spawned: "started", touched_path: "same path", tampered: "found in" };
export const edgeLabel = (kind: string) => EDGES[kind] ?? kind.replace(/_/g, " ");
export const kindLabel = (kind: string) => KINDS[kind] ?? kind;

type Viewport = { x: number; y: number; scale: number };

export function Trace({ graph, state, index, selected, onSelect, onBuild, busy }: {
  graph: TraceGraph | null; state: TraceState | null; index: EvidenceIndex; selected: string | null;
  onSelect: (id: string) => void; onBuild: () => void; busy: boolean;
}) {
  const [mode, setMode] = useState<"tree" | "near">("tree");
  const [query, setQuery] = useState("");
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const seed = graph?.nodes.some((node) => node.id === selected) ? selected : null;
  const near = mode === "near" && seed != null;

  const layout = useMemo<Layout>(() => {
    if (!graph) return { nodes: [], edges: [], width: 0, height: 0 };
    const needle = query.trim().toLowerCase();
    const matches = (node: TraceNode) =>
      (!needle || `${node.label} ${node.detail} ${node.badges.join(" ")}`.toLowerCase().includes(needle)) && (!flaggedOnly || node.score > 0);
    return near ? neighbourLayout(graph, seed, matches) : treeLayout(graph, matches);
  }, [graph, near, near ? seed : null, query, flaggedOnly]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!graph) {
    return (
      <Empty title="Trace has not been built">
        <p>Trace links each process to its parent, connections, injections, signs of tampering and autostart entries.</p>
        <button type="button" className="primary" disabled={busy} onClick={onBuild}>Build Trace</button>
      </Empty>
    );
  }
  const total = near
    ? new Set(graph.edges.filter((edge) => edge.from === seed || edge.to === seed).flatMap((edge) => [edge.from, edge.to])).size || 1
    : graph.nodes.filter((node) => node.kind === "process").length;
  const others = graph.nodes.filter((node) => node.kind !== "process").length;
  const hidden = total - layout.nodes.length;
  return (
    <div className="view">
      {state?.state === "stale" && (
        <div className="callout">
          <p><strong>Trace is out of date.</strong> {state.reason}</p>
          <button type="button" disabled={busy} onClick={onBuild}>Build again</button>
        </div>
      )}
      <div className="toolbar">
        <label className="search">
          <input type="search" value={query} placeholder="Filter nodes" aria-label="Filter nodes" onChange={(event) => setQuery(event.target.value)} />
        </label>
        <Choice label="Layout" value={near ? "near" : "tree"} onChange={(id) => setMode(id)} options={[{ id: "tree", label: "Process tree" }, { id: "near", label: "Around selection" }]} />
        <label className="check"><input type="checkbox" checked={flaggedOnly} onChange={(event) => setFlaggedOnly(event.target.checked)} />Only with a score</label>
        <span className="tally" role="status">
          {hidden > 0 ? `${layout.nodes.length} of ${count(total, "node")}, ${hidden} hidden by the filter` : count(layout.nodes.length, "node")}
        </span>
      </div>
      {((graph.notes?.length ?? 0) > 0 || (!near && others > 0) || (mode === "near" && !seed)) && (
        <ul className="notes">
          {mode === "near" && !seed && <li>Select a node to see what surrounds it.</li>}
          {!near && others > 0 && <li>{count(others, "other node")} not shown here. Select a process, then Around selection.</li>}
          {graph.notes?.map((note) => <li key={note}>{note}</li>)}
        </ul>
      )}
      {layout.nodes.length === 0
        ? <Empty title="No nodes match"><button type="button" onClick={() => { setQuery(""); setFlaggedOnly(false); }}>Clear filter</button></Empty>
        : <Canvas layout={layout} index={index} selected={seed} onSelect={onSelect} onExpand={(id) => { onSelect(id); setMode("near"); }} />}
      <p className="legend">
        <span><svg width="28" height="8" aria-hidden="true"><path className="edge" d="M0 4h28" /></svg>Direct link</span>
        <span><svg width="28" height="8" aria-hidden="true"><path className="edge" data-candidate="true" d="M0 4h28" /></svg>Uncertain link</span>
        <span>Scroll to zoom, drag to move, double-click a node to see around it</span>
      </p>
    </div>
  );
}

const clampScale = (scale: number) => Math.min(2, Math.max(0.15, scale));

function Canvas({ layout, index, selected, onSelect, onExpand }: {
  layout: Layout; index: EvidenceIndex; selected: string | null; onSelect: (id: string) => void; onExpand: (id: string) => void;
}) {
  const svg = useRef<SVGSVGElement>(null);
  const [port, setPort] = useState<Viewport>({ x: 24, y: 24, scale: 1 });
  const drag = useRef<{ x: number; y: number; port: Viewport; moved: boolean } | null>(null);

  function fit(minimum: number) {
    const box = svg.current?.getBoundingClientRect();
    if (!box) return;
    const scale = Math.min(1, Math.max(minimum, Math.min((box.width - 48) / layout.width, (box.height - 48) / layout.height)));
    // When the whole graph would be unreadable, start on what matters.
    const focus = layout.nodes.find((spot) => spot.node.id === selected)
      ?? layout.nodes.reduce((top, spot) => (spot.node.score > top.node.score ? spot : top));
    const place = (room: number, size: number, at: number) => {
      const free = room - size * scale;
      return free >= 48 ? free / 2 : Math.min(24, Math.max(free - 24, room / 2 - at * scale));
    };
    setPort({
      scale, x: place(box.width, layout.width, focus.x + NODE.width / 2), y: place(box.height, layout.height, focus.y + NODE.height / 2),
    });
  }

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => fit(0.7), [layout]);

  function zoom(factor: number, clientX?: number, clientY?: number) {
    const box = svg.current?.getBoundingClientRect();
    if (!box) return;
    const x = clientX == null ? box.width / 2 : clientX - box.left;
    const y = clientY == null ? box.height / 2 : clientY - box.top;
    setPort((old) => {
      const scale = clampScale(old.scale * factor);
      const ratio = scale / old.scale;
      return { scale, x: x - (x - old.x) * ratio, y: y - (y - old.y) * ratio };
    });
  }

  useEffect(() => {
    const element = svg.current;
    // React's wheel handler is passive, so it cannot stop the page scrolling.
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      zoom(Math.exp(-event.deltaY * 0.0015), event.clientX, event.clientY);
    };
    element?.addEventListener("wheel", onWheel, { passive: false });
    return () => element?.removeEventListener("wheel", onWheel);
  }, []);

  function onPointerMove(event: PointerEvent) {
    const from = drag.current;
    if (!from) return;
    const dx = event.clientX - from.x;
    const dy = event.clientY - from.y;
    if (!from.moved && Math.hypot(dx, dy) < 4) return;
    if (!from.moved) svg.current?.setPointerCapture(event.pointerId);
    from.moved = true;
    setPort({ ...from.port, x: from.port.x + dx, y: from.port.y + dy });
  }

  return (
    <div className="canvas">
      <svg
        ref={svg} aria-label="Trace graph"
        onPointerDown={(event) => { if (event.button === 0) drag.current = { x: event.clientX, y: event.clientY, port, moved: false }; }}
        onPointerMove={onPointerMove} onPointerUp={() => { drag.current = null; }} onPointerCancel={() => { drag.current = null; }}
      >
        <g transform={`translate(${port.x} ${port.y}) scale(${port.scale})`}>
          {layout.edges.map(({ edge, from, to }) => {
            const forward = from.x <= to.x;
            const x1 = from.x + (forward ? NODE.width : 0);
            const x2 = to.x + (forward ? 0 : NODE.width);
            const y1 = from.y + NODE.height / 2;
            const y2 = to.y + NODE.height / 2;
            const bend = (x1 + x2) / 2;
            return (
              <path key={edge.id} className="edge" data-candidate={isCandidate(edge)} d={`M${x1} ${y1}C${bend} ${y1} ${bend} ${y2} ${x2} ${y2}`}>
                <title>{[edgeLabel(edge.kind), isCandidate(edge) && "uncertain", edge.matchDetail].filter(Boolean).join(", ")}</title>
              </path>
            );
          })}
          {layout.nodes.map(({ node, x, y }) => {
            const found = index.byId.get(node.id);
            const flags: Flag[] = found?.spec.flags?.(found.row) ?? [];
            const about = node.badges.length ? node.badges.map(sentence).join(", ") : kindLabel(node.kind);
            return (
              <g
                key={node.id} className="node" transform={`translate(${x} ${y})`} data-severity={worst(flags) ?? "info"}
                role="button" tabIndex={0} aria-pressed={node.id === selected} aria-label={`${node.label}. ${about}`}
                onClick={() => onSelect(node.id)} onDoubleClick={() => onExpand(node.id)}
                onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onSelect(node.id); } }}
              >
                <title>{`${node.label}\n${node.detail}`}</title>
                <rect width={NODE.width} height={NODE.height} rx={6} />
                <rect className="edge-mark" width={4} height={NODE.height - 12} x={5} y={6} rx={2} />
                <text x={17} y={19}>{clip(node.label, 28)}</text>
                <text x={17} y={36} className="sub">{clip(about, 34)}</text>
              </g>
            );
          })}
        </g>
      </svg>
      <div className="zoom">
        <button type="button" onClick={() => zoom(1 / 1.25)} aria-label="Zoom out">−</button>
        <button type="button" onClick={() => fit(0.15)}>Fit</button>
        <button type="button" onClick={() => zoom(1.25)} aria-label="Zoom in">+</button>
      </div>
    </div>
  );
}

const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

/** Links of the selected node, shown above its evidence in the inspector. */
export function NodeLinks({ graph, id, onSelect }: { graph: TraceGraph; id: string; onSelect: (id: string) => void }) {
  const names = new Map(graph.nodes.map((node) => [node.id, node]));
  const node = names.get(id);
  const links = graph.edges.filter((edge) => edge.from === id || edge.to === id);
  if (!node) return null;
  return (
    <>
      {links.length === 0 && <p className="hint">Nothing in Trace is linked to this.</p>}
      {links.slice(0, 60).map((edge) => {
        const other = names.get(edge.from === id ? edge.to : edge.from);
        return other && (
          <button key={edge.id} type="button" className="row-link" title={edge.matchDetail ?? undefined} onClick={() => onSelect(other.id)}>
            <span>{edgeLabel(edge.kind)} {edge.from === id ? "→" : "←"} {other.label}</span>
            {isCandidate(edge) && <span className="caution-tag">Uncertain</span>}
          </button>
        );
      })}
      {links.length > 60 && <p className="hint">Showing the first 60 of {links.length}.</p>}
    </>
  );
}
