import { useEffect, useState } from "react";
import { api } from "../../api/client";
import type { IncidentDetail, IncidentFinding, IncidentFindingPage, IncidentMove } from "../../api/types";

const PAGE = 200;

/** A finding after moves of its incident: a move takes every finding its state allows (incidents.move). */
export function moved(finding: IncidentFinding, moves: IncidentMove[]): IncidentFinding {
  let { disposition, resolution } = finding;
  for (const m of moves) {
    if (m.event === "acknowledge" ? disposition === "open" : m.event === "resolve" ? disposition !== "resolved" : disposition === "resolved") {
      disposition = m.state;
      resolution = m.reason as IncidentFinding["resolution"];
    }
  }
  return disposition === finding.disposition && resolution === finding.resolution ? finding : { ...finding, disposition, resolution };
}

/** `more` put among `items`, once each and the newer answer wins, oldest first. */
export function merge(items: IncidentFinding[], more: IncidentFinding[]): IncidentFinding[] {
  const byId = new Map(items.map((f) => [f.id, f]));
  for (const f of more) byId.set(f.id, f);
  return [...byId.values()].sort((a, b) => Date.parse(a.observed) - Date.parse(b.observed) || a.id - b.id);
}

interface Held {
  detail: IncidentDetail;
  items: IncidentFinding[];
  next: string | null;
  /** Whether pages after the first were loaded, so that `next` is no longer the incident's own. */
  further: boolean;
}

const begin = (detail: IncidentDetail): Held => ({ detail, items: detail.timeline, next: detail.timeline_next ?? null, further: false });

/** The incident as it is now, with the findings loaded so far: a note or a move brings its first page again and nothing
 * else (C3); the rest are moved here as the server moved them. */
function follow(held: Held, detail: IncidentDetail): Held {
  if (detail.findings < held.items.length) return begin(detail); // Retention took some: which, only the server knows.
  const since = detail.moves.slice(held.detail.moves.length);
  return { ...held, detail, items: merge(held.items.map((f) => moved(f, since)), detail.timeline), next: held.further ? held.next : (detail.timeline_next ?? null) };
}

/** The findings of an incident, a page at a time, and the one its address names wherever that is. */
export function useFindings(detail: IncidentDetail | null, named: number | null) {
  const [held, setHeld] = useState<Held | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "failed">("idle");
  let current = held;
  if (detail && held?.detail !== detail) {
    current = held ? follow(held, detail) : begin(detail);
    setHeld(current);
  }
  const id = detail?.id;
  const ready = current !== null;
  const missing = ready && named !== null && !current!.items.some((f) => f.id === named);

  useEffect(() => {
    if (!missing || id === undefined) return;
    let live = true;
    api<IncidentFindingPage>("GET", `/incidents/${id}/findings?finding=${named}&limit=1`).then(
      (page) => live && setHeld((h) => h && { ...h, items: merge(h.items, page.items) }),
      () => {}, // Gone, or not one of this incident: the page is still the incident.
    );
    return () => {
      live = false;
    };
  }, [missing, id, named]);

  async function more() {
    if (!current || state === "loading") return;
    const last = current.items[current.items.length - 1];
    setState("loading");
    try {
      // Without a cursor, findings that arrived since the last page: from the last one on.
      const page = await api<IncidentFindingPage>("GET", `/incidents/${id}/findings?${current.next ? `cursor=${encodeURIComponent(current.next)}` : `finding=${last.id}`}&limit=${PAGE}`);
      setHeld((h) => h && { ...h, items: merge(h.items, page.items), next: page.next_cursor, further: true });
      setState("idle");
    } catch {
      setState("failed");
    }
  }

  const items = current?.items ?? [];
  return { items, left: Math.max(0, (detail?.findings ?? 0) - items.length), more, state };
}
