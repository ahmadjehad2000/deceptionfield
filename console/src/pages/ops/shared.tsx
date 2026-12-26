import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { ApiError } from "../../api/client";
import type { Loaded } from "../../useLoad";

/** The operations area: sensor-level work for people with a role on a site. Every list is 30 a page. */
export type Paged<T> = { page: number; pages: number; count: number; items: T[] };

export const enc = encodeURIComponent;
export const deploymentPath = (name: string) => `/ops/deployments/${enc(name)}`;
export const deliveryPath = (name: string, destination: string) => `/ops/fleet/${enc(name)}/${enc(destination)}`;
export const observationPath = (id: number) => `/ops/observations/${id}`;

export const problem = (e: unknown, fallback: string) =>
  e instanceof ApiError && typeof e.detail === "string" ? e.detail : e instanceof ApiError && e.status === 403 ? "Your role on this site cannot do that." : fallback;

const SECTIONS: [string, string][] = [
  ["/ops", "Overview"],
  ["/ops/fleet", "Fleet"],
  ["/ops/deployments", "Deployments"],
  ["/ops/findings", "Findings"],
  ["/ops/observations", "Observations"],
  ["/ops/placements", "Placements"],
  ["/ops/destinations", "Site destinations"],
];

export function OpsNav() {
  return (
    <nav className="page-tabs" aria-label="Operations">
      {SECTIONS.map(([to, label]) => (
        <NavLink key={to} to={to} end={to === "/ops"}>
          {label}
        </NavLink>
      ))}
    </nav>
  );
}

/** Loading and error states the same way on every operations page; `children` renders the data. */
export function Show<T>({ result, what, children }: { result: Loaded<T>; what: string; children: (data: T) => ReactNode }) {
  if (result.state === "loading") return <p className="muted">Loading {what}…</p>;
  if (result.state === "error")
    return <p role="alert" className="fail">{result.status === 404 ? `No such ${what}, or not on a site you have a role on.` : result.message}</p>;
  return <>{children(result.data)}</>;
}

export function Pager({ page, pages, go, words = ["Newer", "Older"] }: { page: number; pages: number; go: (page: number) => void; words?: [string, string] }) {
  if (pages <= 1) return null;
  return (
    <p className="actions">
      <button type="button" disabled={page <= 1} onClick={() => go(page - 1)}>{words[0]}</button>
      <span className="muted">Page {page} of {pages}</span>
      <button type="button" disabled={page >= pages} onClick={() => go(page + 1)}>{words[1]}</button>
    </p>
  );
}
