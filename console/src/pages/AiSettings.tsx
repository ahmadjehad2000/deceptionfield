import { useEffect, useRef, useState } from "react";
import { Navigate } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Org } from "../api/types";
import { useSession } from "../session";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";
import { useSaving } from "./setup/stepKit";

const NONE = "none";
// The provider types the host configuration can name (docs/ai.md); one this console does not know is shown as sent.
const PROVIDER_TYPE: Record<string, string> = { openai: "OpenAI-compatible", ollama: "Ollama" };
type Saved = { step: "idle" } | { step: "saved" } | { step: "failed"; message: string };

/** The organization's AI provider, for MSSP admins. The choices are the profiles in the host config. */
export function AiSettings() {
  const { me } = useSession();
  if (me?.org_role !== "mssp_admin") return <Navigate to="/" replace />;
  return <AiSettingsPage />;
}

function AiSettingsPage() {
  const { result } = useLoad<Org>("/org");
  usePageTitle("AI");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div>
      <h1 ref={heading} tabIndex={-1}>AI</h1>
      <p className="lede">
        Incidents are always explained from playbooks. A provider adds optional summaries and plan recommendations, for the clients that turn AI on.
      </p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">The AI settings could not be loaded.</p>}
      {result.state === "ready" && <ProviderForm org={result.data} />}
    </div>
  );
}

function ProviderForm({ org }: { org: Org }) {
  const providers = org.ai_providers ?? [];
  const [saved, setSaved] = useState(org.ai_provider || NONE);
  const [choice, setChoice] = useState(saved);
  const [outcome, setOutcome] = useState<Saved>({ step: "idle" });
  const { busy, run } = useSaving();
  const alertRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (outcome.step === "failed") alertRef.current?.focus();
  }, [outcome]);

  async function save() {
    setOutcome({ step: "idle" });
    await run(async () => {
      try {
        const next = await api<Org>("PATCH", "/org", { ai_provider: choice });
        setSaved(next.ai_provider);
        setChoice(next.ai_provider);
        setOutcome({ step: "saved" });
      } catch (e) {
        setOutcome({ step: "failed", message: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The provider could not be saved." });
      }
    });
  }

  const picked = providers.find((p) => p.name === choice);
  // A saved provider the host config no longer lists stays visible, so the picker never shows a wrong choice.
  const orphan = choice !== NONE && !picked;
  return (
    <section>
      <h2>Provider</h2>
      <div className="field">
        <label htmlFor="ai-provider">AI provider</label>
        <select id="ai-provider" value={choice} disabled={busy} aria-describedby="ai-provider-note" onChange={(e) => { setChoice(e.target.value); setOutcome({ step: "idle" }); }}>
          <option value={NONE}>None</option>
          {providers.map((p) => (
            <option key={p.name} value={p.name}>{p.name} ({PROVIDER_TYPE[p.type] ?? p.type}, {p.hosted ? "hosted" : "local"})</option>
          ))}
          {orphan && <option value={choice}>{choice} (not in the host configuration)</option>}
        </select>
        <small id="ai-provider-note" className="muted">
          {choice === NONE && "No AI calls are made. Every page works from playbooks."}
          {picked?.hosted && "Hosted provider: names, addresses, users and decoy labels are redacted before any data leaves, and free-text evidence is not sent."}
          {picked && !picked.hosted && "Local provider: data stays on your network."}
          {orphan && "This provider is no longer in the host configuration. Choose another or None."}
        </small>
      </div>
      {providers.length === 0 && <p className="muted">No providers are set up. An operator adds them to the host configuration.</p>}
      {providers.length > 0 && <p className="muted">Each client also has its own switch, off by default, on the client's page.</p>}
      <div className="actions">
        <button type="button" className="primary" disabled={busy || choice === saved} onClick={save}>Save</button>
      </div>
      {outcome.step === "saved" && <p role="status">Saved.</p>}
      {outcome.step === "failed" && <p ref={alertRef} tabIndex={-1} role="alert" className="fail">{outcome.message}</p>}
    </section>
  );
}
