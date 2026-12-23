import { useCallback, useEffect, useRef, useState } from "react";
import {
  api, type AiNarrative, type CaseBrief, type CaseStatus, type EvidenceThread, type Snapshot, type TraceGraph,
} from "../api";
import { message } from "../lib/format";

export type CaseData = {
  snap: Snapshot | null;
  status: CaseStatus | null;
  graph: TraceGraph | null;
  brief: CaseBrief | null;
  threads: EvidenceThread[];
  narrative: AiNarrative | null;
  loadError: string | null;
};

const NOTHING: CaseData = {
  snap: null, status: null, graph: null, brief: null, threads: [], narrative: null, loadError: null,
};

/** Polls a small status record and reloads evidence only when it changed. */
export function useCase(dir: string | null) {
  const [data, setData] = useState<CaseData>(NOTHING);
  const current = useRef(dir);
  current.current = dir;
  const wake = useRef<() => void>(() => {});

  const reload = useCallback(async () => {
    if (!dir) return;
    const [snap, graph, brief, threads, narrative] = await Promise.all([
      api.snapshot(dir), api.getTraceGraph(dir), api.getCaseBrief(dir),
      api.listEvidenceThreads(dir), api.getLatestNarrative(dir),
    ]);
    if (current.current !== dir) return;
    setData((old) => ({ ...old, snap, graph, brief, threads, narrative, loadError: null }));
  }, [dir]);

  useEffect(() => {
    setData(NOTHING);
    if (!dir) return;
    let stopped = false;
    let timer = 0;
    let revision: string | null = null;
    let polling = false;
    let again = false;
    const poll = async () => {
      if (polling) {
        again = true;
        return;
      }
      polling = true;
      window.clearTimeout(timer);
      let busy = false;
      try {
        const status = await api.status(dir);
        if (stopped) return;
        busy = status.busy;
        const seen = `${status.revision}|${status.running?.id ?? ""}`;
        if (seen !== revision) {
          await reload();
          revision = seen;
        }
        if (!stopped) setData((old) => ({ ...old, status, loadError: null }));
      } catch (error) {
        if (!stopped) setData((old) => ({ ...old, loadError: message(error) }));
      } finally {
        polling = false;
        if (!stopped) timer = window.setTimeout(poll, again ? 0 : busy ? 1000 : 3000);
        again = false;
      }
    };
    wake.current = () => void poll();
    void poll();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [dir, reload]);

  const refresh = useCallback(() => wake.current(), []);
  return { ...data, reload, refresh };
}
