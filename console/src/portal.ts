import type { Me } from "./api/types";

export const monitoringPath = (slug: string) => `/clients/${encodeURIComponent(slug)}/monitoring`;

/** Where a portal user lands: their client's monitoring page, or the chooser at "/" when they have several. */
export function portalHome(me: Me): string {
  const slugs = Object.keys(me.clients);
  return slugs.length === 1 ? monitoringPath(slugs[0]) : "/";
}

/** Usage is for MSSP roles and client admins; the server scopes what each of them gets. */
export const seesUsage = (me: Me): boolean => !me.portal && (me.org_role !== null || Object.values(me.clients).includes("client_admin"));
