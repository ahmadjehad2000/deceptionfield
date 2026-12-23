import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Org } from "../../api/types";
import { BrandForm } from "../../components/BrandForm";
import { useLoad } from "../../useLoad";

/** The organization's name, colours and logo, for its administrators. */
export function Branding() {
  const { result } = useLoad<Org>("/org");
  const [saved, setSaved] = useState(false);
  if (result.state === "loading") return <p role="status">Loading</p>;
  if (result.state === "error") return <p role="alert" className="fail">The branding could not be loaded.</p>;
  async function save(patch: Record<string, unknown>): Promise<string | null> {
    setSaved(false);
    try {
      await api("PATCH", "/org", patch);
      return null;
    } catch (e) {
      return e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The branding could not be saved.";
    }
  }
  return (
    <div className="wizard brand-settings">
      <p className="lede">Everyone sees this: your team, your clients' portal, the sign-in page and the reports.</p>
      <BrandForm org={result.data} save={save} onSaved={() => setSaved(true)} title="Organization branding" action="Save" />
      <p role="status" className="muted">{saved && "Saved. The header shows it now."}</p>
    </div>
  );
}
