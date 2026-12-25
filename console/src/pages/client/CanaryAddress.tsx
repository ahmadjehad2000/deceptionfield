import { useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import type { CanaryAddress as Address } from "../../api/types";
import { useLoad } from "../../useLoad";

/** Where this client's canary links and files point. An address that cannot be reached where a link is planted means
 *  that the link never fires, and nobody would know. */
export function CanaryAddress({ slug, canSet }: { slug: string; canSet: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/canary-address`;
  const { result, reload } = useLoad<Address>(path);
  const [typed, setTyped] = useState<string | null>(null);
  const [state, setState] = useState<{ step: "idle" | "saving" | "saved" } | { step: "failed"; message: string }>({ step: "idle" });
  if (result.state !== "ready" || typeof result.data?.address !== "string") return null;
  const a = result.data;
  const value = typed ?? a.address;
  async function save(e: FormEvent) {
    e.preventDefault();
    if (state.step === "saving") return;
    setState({ step: "saving" });
    try {
      await api<Address>("PUT", path, { address: value.trim() });
      setTyped(null);
      setState({ step: "saved" });
      reload();
    } catch (err) {
      setState({ step: "failed", message: err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The address was not saved." });
    }
  }
  return (
    <section id="canary-address">
      <h2>Address of canary links</h2>
      <p>{a.used ? <>Links and files of this client call <span className="mono">{a.used}</span>{a.address ? "." : ", as every client's do."}</> : "No address is set yet, so links work only where this page's own address does."}</p>
      {canSet && (
        <form onSubmit={(e) => void save(e)}>
          <label htmlFor="canary-address-input">An address of its own</label>
          <input id="canary-address-input" type="text" inputMode="url" value={value} placeholder={a.default ?? "https://links.example.com"} maxLength={200}
            onChange={(e) => { setTyped(e.target.value); setState({ step: "idle" }); }} />
          <button type="submit" aria-disabled={state.step === "saving" || value.trim() === a.address}>{state.step === "saving" ? "Saving" : "Save address"}</button>
        </form>
      )}
      <p className="small muted">
        For a client whose network cannot reach the usual one. It must lead to this manager. What is planted already keeps its old address: download and plant those again. Then open one link from where it is planted, and see the hit arrive.
      </p>
      {state.step === "saved" && <p role="status" className="ok">Saved. New links use it from now on.</p>}
      {state.step === "failed" && <p role="alert" className="fail">{state.message}</p>}
    </section>
  );
}
