import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { api, csrfToken } from "../api/client";
import type { Branding } from "../api/types";
import { applyBranding, DEFAULT_NAME } from "../brand";
import { portalHome, seesUsage } from "../portal";
import { useSession } from "../session";

/** A menu item that begins a group: a line stands before it. */
const group = ({ isActive }: { isActive: boolean }) => (isActive ? "group active" : "group");

export function Layout() {
  const { me, status } = useSession();
  const { pathname } = useLocation();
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
              <Link className={`account${pathname === "/account" ? " active" : ""}`} to="/account" title="Your account and second factors">{me?.username}</Link>
              <form className="signout" action="/logout/" method="post">
                <input type="hidden" name="csrfmiddlewaretoken" value={csrfToken()} />
                <button type="submit">Sign out</button>
              </form>
            </>
          )}
        </div>
      </header>
      <main id="main" className={dashboard ? "wrap" : "wrap page"} tabIndex={-1}>
        <Outlet />
      </main>
    </>
  );
}
