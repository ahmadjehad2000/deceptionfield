import type { SourceProfile } from "../api/types";
import { Badge } from "./Badge";

export const CATEGORY: Record<SourceProfile["category"], string> = {
  "tor-exit": "Tor exit",
  hosting: "Hosting or cloud",
  other: "ISP or other",
  internal: "Internal address",
};

/** Where an address is, in words: "Amsterdam, Netherlands", or the country code alone. */
export function place(p: SourceProfile): string {
  const country = p.country_name || p.country;
  return [p.city, country].filter(Boolean).join(", ");
}

export const asLabel = (p: SourceProfile) => (p.asn ? `AS${p.asn}${p.as_org ? ` ${p.as_org}` : ""}` : p.as_org);

/**
 * What open data says of a source, on one line: country, autonomous system, what kind of network, and how many
 * blocklists name it. Nothing when there is no profile yet. `detail` adds the city and the reverse DNS name.
 */
export function SourceChip({ profile, detail = false }: { profile: SourceProfile | null | undefined; detail?: boolean }) {
  if (!profile) return null;
  if (profile.scope !== "public") {
    return (
      <span className="source-chip">
        <Badge tone="info">{profile.scope === "private" ? CATEGORY.internal : "Reserved address"}</Badge>
      </span>
    );
  }
  const listed = profile.feeds.length;
  const where = detail ? place(profile) : profile.country_name || profile.country;
  return (
    <span className="source-chip">
      {profile.country && (
        <abbr className="cc" title={profile.country_name || profile.country}>
          {profile.country}
        </abbr>
      )}
      {detail && where && <span>{where}</span>}
      {(profile.asn || profile.as_org) && <span className="muted">{asLabel(profile)}</span>}
      {profile.category !== "other" && <Badge tone={profile.category === "tor-exit" ? "warn" : "muted"}>{CATEGORY[profile.category]}</Badge>}
      {listed > 0 && (
        <Badge tone="fail">
          <span title={profile.feeds.map((f) => f.title).join(", ")}>{listed === 1 ? `On ${profile.feeds[0].title}` : `On ${listed} blocklists`}</span>
        </Badge>
      )}
      {profile.routed === false && <Badge tone="warn">Not routed</Badge>}
      {detail && profile.ptr && (
        <span className="mono" title={profile.ptr_confirmed ? "Forward-confirmed" : "Not forward-confirmed"}>
          {profile.ptr}
        </span>
      )}
    </span>
  );
}
