import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { api, csrfToken } from "../api/client";
import type { Branding, Me } from "../api/types";
import { applyBranding, DEFAULT_NAME } from "../brand";
import { portalHome, seesUsage } from "../portal";
import { useSession } from "../session";
import { ErrorBoundary } from "./ErrorBoundary";

/** What this install runs, and for an administrator that a newer release is out until they put the notice away. */
function Version({ me }: { me: Me }) {
  if (!me.version) return null;
  const admin = me.org_role === "mssp_admin";
  const fresh = me.update && me.update !== me.preferences?.hide_update ? me.update : null;
  if (!admin) return <span className="version">{me.version}</span>;
  return (
    <Link className={fresh ? "version fresh" : "version"} to="/settings?tab=maintenance#updates"
      aria-label={fresh ? `Version ${me.version}. Version ${fresh} is out: see how to upgrade` : `Version ${me.version}: see updates`}>
      {me.version}{fresh && <span className="fresh-note">{fresh}<span className="fresh-words">is out</span></span>}
    </Link>
  );
}

const LOOK_MS = 60_000;

/** For an MSSP admin where a second one has to approve: that somebody waits for them, wherever they are in the console
 * (C6). Asked again each minute, and as soon as a request was answered. */
function Waiting({ first }: { first: number }) {
  const [count, setCount] = useState(first);
  useEffect(() => {
    const look = () => document.visibilityState !== "hidden" && void api<{ waiting: number }>("GET", "/approvals/waiting").then((r) => setCount(r.waiting), () => {});
    const timer = setInterval(look, LOOK_MS);
    window.addEventListener("df:approvals", look);
    return () => {
      clearInterval(timer);
      window.removeEventListener("df:approvals", look);
    };
  }, []);
  return (
    <span role="status" className="waiting-status">
      {count > 0 && <Link className="waiting" to="/settings?tab=approvals" aria-label={`${count} request${count === 1 ? "" : "s"} of another admin wait${count === 1 ? "s" : ""} for your approval`}>{count} to approve</Link>}
    </span>
  );
}

/** A menu item that begins a group: a line stands before it. */
const group = ({ isActive }: { isActive: boolean }) => (isActive ? "group active" : "group");

export function Layout() {
  const { me, status } = useSession();
  const { pathname, search } = useLocation();
  // The dashboard's body has its own look; every other page takes pages.css.
  const dashboard = pathname === "/";
  const [brand, setBrand] = useState<{ displayName: string; logo: string | null }>({ displayName: DEFAULT_NAME, logo: null });

  useEffect(() => {
    const load = () => api<Branding>("GET", "/branding").then((b) => setBrand(applyBranding(b))).catch(() => {});
    load();
    // Pages that change the branding (the setup wizard) announce it so the header follows.
    window.addEventListener("df:branding", load);
    return () => window.removeEventListener("df:branding", load);
  }, []);

  return (
    <>
      <a className="skip" href="#main">Skip to the page</a>
      <header>
        <div className="wrap top">
          <Link className="brand" to="/">
            {brand.logo ? <img src={brand.logo} alt={brand.displayName} height={32} /> : <strong>{brand.displayName}</strong>}
          </Link>
          {status === "ready" && (
            <>
              {me && <Version me={me} />}
              {/* In the order of the work: what happened, what to do about it, what it runs on. */}
              <nav aria-label="Main">
                {me?.portal ? (
                  <NavLink to={portalHome(me)} end>Monitoring</NavLink>
                ) : (
                  <Link to="/" className={dashboard || pathname.startsWith("/clients") ? "active" : undefined} aria-current={dashboard ? "page" : undefined}>Clients</Link>
                )}
                <NavLink to="/incidents">Incidents</NavLink>
                <NavLink to="/sources">Sources</NavLink>
                {me?.org_role && <NavLink to="/campaigns">Campaigns</NavLink>}
                {me?.org_role && <NavLink to="/detections" className={group}>Detections</NavLink>}
                {me?.org_role && <NavLink to="/playbooks">Playbooks</NavLink>}
                {me && !me.portal && Object.keys(me.sites).length > 0 && <NavLink to="/ops" className={group}>Operations</NavLink>}
                {me?.org_role && <NavLink to="/destinations">Destinations</NavLink>}
                {me && seesUsage(me) && <NavLink to="/usage">Usage</NavLink>}
                {me?.org_role === "mssp_admin" && <NavLink to="/settings">Settings</NavLink>}
              </nav>
              {typeof me?.approvals === "number" && <Waiting first={me.approvals} />}
              <Link className={`account${pathname === "/account" ? " active" : ""}`} to="/account" title="Your settings">
                <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="5" r="3" /><path d="M2.5 14a5.5 5.5 0 0 1 11 0" /></svg>
                <span className="sr">Your settings: </span>{me?.username}
              </Link>
              <form className="signout" action="/logout/" method="post">
                <input type="hidden" name="csrfmiddlewaretoken" value={csrfToken()} />
                <button type="submit">Sign out</button>
              </form>
            </>
          )}
        </div>
      </header>
      <main id="main" className={dashboard ? "wrap" : "wrap page"} tabIndex={-1}>
        <ErrorBoundary at={pathname + search}><Outlet /></ErrorBoundary>
      </main>
    </>
  );
}
