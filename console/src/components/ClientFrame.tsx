import type { ReactNode, RefObject } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../session";

export type ClientTab = "overview" | "incidents" | "monitoring" | "agents" | "decoys" | "destinations" | "settings";
/** The page's own words before the client's name, for a screen reader: the tab shows them to everyone else. */
const ABOUT: Record<ClientTab, string> = { overview: "", incidents: "Incidents for", monitoring: "Monitoring for", agents: "Agents of", decoys: "Decoys of", destinations: "Destinations for", settings: "Settings of" };

export const clientPath = (slug: string, tab: ClientTab = "overview") => {
  const base = `/clients/${encodeURIComponent(slug)}`;
  return tab === "overview" ? base : tab === "incidents" || tab === "monitoring" || tab === "destinations" ? `${base}/${tab}` : `${base}?tab=${tab}`;
};

/** The same head on every page of one client: the way back, the client's name and where in it you are. */
export function ClientFrame({ slug, name, tab, heading, aside, children }: { slug: string; name: string; tab: ClientTab; heading?: RefObject<HTMLHeadingElement>; aside?: ReactNode; children: ReactNode }) {
  const { me } = useSession();
  const portal = me?.portal ?? false;
  const several = portal && Object.keys(me?.clients ?? {}).length > 1;
  const manages = !!me?.org_role || me?.clients[slug] === "client_admin";
  const tabs: [ClientTab, string, boolean][] = [
    ["overview", "Overview", !portal],
    ["incidents", "Incidents", !portal],
    ["monitoring", "Monitoring", true],
    ["incidents", "Incidents", portal],
    ["agents", "Agents", !portal],
    ["decoys", "Decoys", !portal],
    ["destinations", "Destinations", !portal && manages],
    ["settings", "Settings", !portal],
  ];
  return (
    <div>
      {(!portal || several) && (
        <nav className="crumbs" aria-label="Breadcrumb"><Link to="/">{portal ? "All clients" : "Clients"}</Link> <span aria-hidden="true">/</span> <span>{name}</span></nav>
      )}
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>{ABOUT[tab] && <><span className="sr">{ABOUT[tab]}</span>{" "}</>}{name}</h1>
        {aside}
      </div>
      <nav className="page-tabs" aria-label="Client">
        {tabs.filter(([, , shown]) => shown).map(([id, label]) => (
          <Link key={id} to={clientPath(slug, id)} aria-current={id === tab ? "page" : undefined}>{label}</Link>
        ))}
      </nav>
      {children}
    </div>
  );
}
