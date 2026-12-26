import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { Incident, IncidentPage } from "../../api/types";
import { before, listPath, type Filters } from "./filters";

export const REFRESH_MS = 60_000;
export type Loaded = { state: "loading" } | { state: "error"; message: string } | { state: "ready"; items: Incident[]; next: string | null; more: "idle" | "loading" | "failed" };

/** A list as it was left, by its place in the browser's history: going back shows the same rows at the same height. */
interface Left { path: string; items: Incident[]; next: string | null; scroll: number; opened: number | null }
const left = new Map<string, Left>();
const KEPT = 20;

/** For tests: forget every list that was left. */
export const forgetLists = () => left.clear();
/** Whether this place in the history is a list that was left, and so is about to be shown as it was. */
export const wasLeft = (key: string) => left.has(key);

/** The incidents of a filter: pages on request, and each minute a look at what is new, which changes the rows shown in
 * place and only counts the others, so nothing moves under a reader (C7). */
export function useIncidentList(client: string | undefined, filters: Filters) {
  const { key } = useLocation();
  const path = listPath(client, filters);
  const [back] = useState(() => {
    const found = left.get(key);
    return found?.path === path ? found : null;
  });
  const [result, setResult] = useState<Loaded>(back ? { state: "ready", items: back.items, next: back.next, more: "idle" } : { state: "loading" });
  const [fresh, setFresh] = useState({ count: 0, more: false });
  const [tick, setTick] = useState(0);
  const now = useRef({ path, sort: filters.sort, result });
  now.current = { path, sort: filters.sort, result };
  const place = useRef({ scroll: back?.scroll ?? 0, opened: back?.opened ?? null });
  const restored = useRef(back !== null);

  const look = useCallback(async () => {
    const asked = now.current.path;
    if (now.current.result.state !== "ready") return;
    const page = await api<IncidentPage>("GET", asked).catch(() => null); // The next minute tries again.
    const shown = now.current.result;
    if (!page || now.current.path !== asked || shown.state !== "ready") return;
    const known = new Set(shown.items.map((i) => i.id));
    const last = shown.items[shown.items.length - 1];
    // One that only moved up from the pages not loaded yet is not new: it would stand after the last row.
    const added = page.items.filter((i) => !known.has(i.id) && (shown.next === null || !last || before(i, last, now.current.sort)));
    const byId = new Map(page.items.map((i) => [i.id, i]));
    setResult((r) => (r.state === "ready" ? { ...r, items: r.items.map((i) => byId.get(i.id) ?? i) } : r));
    setFresh({ count: added.length, more: added.length === page.items.length && page.next_cursor !== null });
  }, []);

  useEffect(() => {
    setFresh({ count: 0, more: false });
    if (restored.current) {
      // Back from an incident: what was done to it shows in its row, also when the filter no longer matches it.
      restored.current = false;
      void look();
      const opened = place.current.opened;
      if (opened !== null)
        api<Incident>("GET", `/incidents/${opened}`).then(
          (i) => setResult((r) => (r.state === "ready" ? { ...r, items: r.items.map((old) => (old.id === opened ? { ...old, state: i.state, resolution: i.resolution, severity: i.severity, assignee: i.assignee, findings: i.findings, last_seen: i.last_seen } : old)) } : r)),
          () => {},
        );
      return;
    }
    setResult({ state: "loading" });
    api<IncidentPage>("GET", path).then(
      (page) => now.current.path === path && setResult({ state: "ready", items: page.items, next: page.next_cursor, more: "idle" }),
      (e) => {
        if (now.current.path !== path) return;
        // For one client a 404 means it has no site you can see: either it is new and has no incidents, or it is not yours.
        if (client && e instanceof ApiError && e.status === 404) setResult({ state: "ready", items: [], next: null, more: "idle" });
        else setResult({ state: "error", message: e instanceof ApiError && typeof e.detail === "string" && e.status !== 404 ? e.detail : "Incidents could not be loaded." });
      },
    );
  }, [path, tick, client, look]);

  useEffect(() => {
    const visible = () => document.visibilityState !== "hidden";
    const timer = setInterval(() => visible() && void look(), REFRESH_MS);
    const seen = () => visible() && void look();
    document.addEventListener("visibilitychange", seen);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", seen);
    };
  }, [look]);

  // The place: put back before the first paint, followed while the list is open, and kept when it closes.
  useLayoutEffect(() => {
    if (back) {
      window.scrollTo?.(0, back.scroll);
      if (back.opened !== null) document.getElementById(`incident-${back.opened}`)?.focus({ preventScroll: true });
    }
    const follow = () => {
      place.current.scroll = window.scrollY;
    };
    window.addEventListener("scroll", follow, { passive: true });
    return () => window.removeEventListener("scroll", follow);
  }, [back]);
  useEffect(
    () => () => {
      const { path: at, result: shown } = now.current;
      if (shown.state !== "ready") return;
      left.delete(key);
      left.set(key, { path: at, items: shown.items, next: shown.next, ...place.current });
      if (left.size > KEPT) left.delete(left.keys().next().value!);
    },
    [key],
  );

  async function loadMore() {
    if (result.state !== "ready" || !result.next || result.more === "loading") return;
    const { items, next } = result;
    setResult({ ...result, more: "loading" });
    try {
      const page = await api<IncidentPage>("GET", listPath(client, filters, next));
      if (now.current.path === path) setResult({ state: "ready", items: [...items, ...page.items.filter((n) => !items.some((o) => o.id === n.id))], next: page.next_cursor, more: "idle" });
    } catch {
      if (now.current.path === path) setResult({ state: "ready", items, next, more: "failed" });
    }
  }

  /** Remember which incident is being opened: coming back puts the focus on its link. */
  const opening = (id: number) => {
    place.current = { scroll: window.scrollY, opened: id };
  };
  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { result, fresh, loadMore, reload, opening };
}
