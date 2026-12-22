import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Client, Plan, PlanItem, Profile } from "../api/types";
import { useSession } from "../session";
import { clientPath } from "../components/ClientFrame";
import { usePageTitle } from "../title";
import { DoneStep } from "./onboard/DoneStep";
import { KitStep, type Kit, type Placed } from "./onboard/KitStep";
import { PlanStep } from "./onboard/PlanStep";
import { ProfileStep } from "./onboard/ProfileStep";

type StepId = "profile" | "plan" | "kit" | "done";
// Three steps. The suggested decoys are listed where they are installed; editing them is a detour, not a step.
const STEPS: { id: StepId; label: string }[] = [
  { id: "profile", label: "Client" },
  { id: "kit", label: "Install" },
  { id: "done", label: "Ready" },
];

export function Onboard() {
  const { slug } = useParams();
  return <Wizard key={slug ?? "new"} slug={slug ?? null} />;
}

function Wizard({ slug }: { slug: string | null }) {
  const { me, org, status } = useSession();
  const navigate = useNavigate();
  const [search, setSearch] = useSearchParams();
  const single = org?.mode === "single";
  const [client, setClient] = useState<Client | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [plan, setPlan] = useState<Plan | null>(null);
  // The once-shown kit lives in memory only, so Back and Forward keep showing it during this visit.
  const [kit, setKit] = useState<Kit | null>(null);
  const [template, setTemplate] = useState<PlanItem[] | null>(null);
  const [step, setStepState] = useState<StepId | null>(slug === null ? "profile" : null);
  const [failure, setFailure] = useState<string | null>(null);
  const [placed, setPlaced] = useState<Placed | null>(null);
  const [verified, setVerified] = useState(false);
  const [direct, setDirect] = useState(false); // The decoys were opened by a link to them, not from the install step.

  function setStep(next: StepId) {
    setStepState(next);
    setSearch({ step: next }, { replace: true });
  }
  const remember = (p: Plan) => {
    setPlan(p);
    if (!p.saved) setTemplate(p.items);
  };

  // The true step comes from the server; ?step=plan only opens the decoys of a client that has a profile.
  useEffect(() => {
    if (slug === null) return;
    let live = true;
    (async () => {
      try {
        const [loaded, stored] = await Promise.all([
          api<Client>("GET", `/clients/${encodeURIComponent(slug)}`),
          api<Profile | null>("GET", `/clients/${encodeURIComponent(slug)}/profile`),
        ]);
        if (!live) return;
        setClient(loaded);
        setProfile(stored);
        if (stored === null) return setStepState("profile");
        const p = await api<Plan>("GET", `/clients/${encodeURIComponent(slug)}/plan`);
        if (!live) return;
        remember(p);
        const direct = search.get("step") === "plan";
        setDirect(direct);
        setStepState(direct ? "plan" : "kit");
      } catch (e) {
        if (live) setFailure(e instanceof ApiError && e.status === 404 ? "This client could not be found." : "The client could not be loaded.");
      }
    })();
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [slug]);

  async function afterProfile(saved: Profile) {
    if (!client) return;
    setProfile(saved);
    try {
      remember(await api<Plan>("GET", `/clients/${encodeURIComponent(client.slug)}/plan`));
      setStep("kit");
    } catch {
      setFailure("The decoy plan could not be loaded.");
    }
  }

  /** The suggested plan becomes the client's once something is installed with it, or the install is put off. */
  async function ready() {
    if (!plan || plan.saved || !slug) return;
    remember(await api<Plan>("PUT", `/clients/${encodeURIComponent(slug)}/plan`, { items: plan.items }));
  }

  const title = single ? "Set up protection" : client ? `Set up ${client.name}` : "Add a client";
  usePageTitle(title);
  if (status === "loading") return <p role="status">Loading</p>;
  if (slug === null && me?.org_role !== "mssp_admin")
    return (
      <p role="alert">
        Only organization administrators can add {single ? "a protected environment" : "a client"}. <Link to="/">Back to the dashboard</Link>
      </p>
    );
  if (failure)
    return (
      <p role="alert">
        {failure} <Link to="/">Back to the dashboard</Link>
      </p>
    );
  if (step === null) return <p role="status">Loading</p>;

  let body;
  if (step === "profile")
    body = (
      <ProfileStep
        client={slug === null ? null : client}
        initial={profile}
        planSaved={!!plan?.saved}
        single={single}
        onCreated={(created) => navigate(`/clients/${encodeURIComponent(created)}/onboard`, { replace: true })}
        onSaved={afterProfile}
      />
    );
  else if (step === "plan" && plan && slug)
    body = (
      <PlanStep slug={slug} plan={plan} template={template}
        onSaved={(saved) => { setPlan(saved); if (direct) navigate(clientPath(slug, "decoys")); else setStep("kit"); }}
        onBack={() => (direct ? navigate(clientPath(slug, "decoys")) : setStep("kit"))} />
    );
  else if (step === "kit" && slug && client && plan)
    body = <KitStep slug={slug} plan={plan} kit={kit} placed={placed} ready={ready} onKit={setKit} onPlaced={setPlaced} onReview={() => { setDirect(false); setStep("plan"); }}
        onSkip={() => { void ready().catch(() => undefined).then(() => setStep("done")); }}
        onDone={(ok, reported) => {
          setVerified(ok);
          if (placed) setPlaced({ ...placed, sensor: reported ?? (placed.kind === "docker" && ok ? placed.sensor : null) } as Placed);
          setStep("done");
        }} />;
  else if (step === "done" && slug && client)
    body = <DoneStep slug={slug} name={client.name} placed={placed} verified={verified} canAdd={!single && me?.org_role === "mssp_admin"} />;
  else body = <p role="status">Loading</p>;

  const at = STEPS.findIndex((s) => s.id === (step === "plan" ? "kit" : step));
  return (
    <div className="wizard">
      <nav className="crumbs" aria-label="Breadcrumb">
        <Link to="/">Clients</Link> <span aria-hidden="true">/</span> {client && <><Link to={clientPath(client.slug)}>{client.name}</Link> <span aria-hidden="true">/</span> </>}<span>{client ? "Setup" : title}</span>
      </nav>
      <h1>{title}</h1>
      <ol className="steps" aria-label="Onboarding steps">
        {STEPS.map((s, n) => (
          <li key={s.id} aria-current={n === at ? "step" : undefined} data-done={n < at || undefined}>{s.label}{n < at && <span className="sr"> (done)</span>}</li>
        ))}
      </ol>
      <div key={step}>{body}</div>
    </div>
  );
}
