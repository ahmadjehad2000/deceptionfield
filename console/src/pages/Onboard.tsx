import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Client, Plan, PlanItem, Profile } from "../api/types";
import { useSession } from "../session";
import { usePageTitle } from "../title";
import { DoneStep } from "./onboard/DoneStep";
import { KitStep, type Kit, type Placed } from "./onboard/KitStep";
import { PlanStep } from "./onboard/PlanStep";
import { ProfileStep } from "./onboard/ProfileStep";
import { clearTrip } from "./onboard/trip";
import { TripStep } from "./onboard/TripStep";

type StepId = "profile" | "plan" | "kit" | "trip" | "done";
// Four steps: the profile and the plan it suggests share one (the plan opens under the saved profile).
const STEPS: { id: StepId; label: string }[] = [
  { id: "profile", label: "Profile and plan" },
  { id: "kit", label: "Kit" },
  { id: "trip", label: "Trip test" },
  { id: "done", label: "Done" },
];

export function Onboard() {
  const { slug } = useParams();
  return <Wizard key={slug ?? "new"} slug={slug ?? null} />;
}

const coveragePercent = (plan: Plan | null) => (plan && plan.coverage.length ? Math.floor((100 * plan.coverage.filter((c) => c.status === "available").length) / plan.coverage.length) : null);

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

  function setStep(next: StepId) {
    setStepState(next);
    setSearch({ step: next }, { replace: true });
  }
  const remember = (p: Plan) => {
    setPlan(p);
    if (!p.saved) setTemplate(p.items);
  };

  // The true step comes from the server; ?step only moves back from the kit step (to the plan) or forward to the trip test.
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
        const hinted = search.get("step");
        if (!p.saved) setStepState("plan");
        else setStepState(hinted === "plan" || hinted === "trip" ? hinted : "kit");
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
      setStep("plan");
    } catch {
      setFailure("The decoy plan could not be loaded.");
    }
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
        onCreated={(created) => navigate(`/clients/${encodeURIComponent(created)}/onboard?step=plan`, { replace: true })}
        onSaved={afterProfile}
      />
    );
  else if (step === "plan" && plan && slug)
    body = (
      <>
        {profile && (
          <p className="note">
            {client?.name}: {profile.industry}, {profile.size} people{profile.environment.length > 0 && `, ${profile.environment.join(", ")}`}.{" "}
            <button type="button" className="link-button" onClick={() => setStep("profile")}>Change the profile</button>
          </p>
        )}
        <PlanStep slug={slug} plan={plan} template={template} onSaved={(saved) => { setPlan(saved); setStep("kit"); }} onBack={() => setStep("profile")} />
      </>
    );
  else if (step === "kit" && slug && client)
    body = <KitStep slug={slug} kit={kit} tryPath={plan?.items.flatMap((i) => (i.surface === "network" && i.audience === "restricted" ? [i.path] : []))[0] ?? null} onKit={setKit} onPlaced={setPlaced} onNext={() => setStep("trip")} onBack={() => setStep("plan")} onSkip={() => setStep("done")} />;
  else if (step === "trip" && slug)
    body = <TripStep
        slug={slug}
        placed={placed}
        tryPath={placed?.tryPath || null}
        onBack={() => setStep("kit")}
        onDone={(ok, reported) => {
          clearTrip(slug);
          setVerified(ok);
          if (placed?.kind === "agent" && placed.sensor === null && reported) setPlaced({ ...placed, sensor: reported });
          setStep("done");
        }}
      />;
  else if (step === "done" && slug && client)
    body = <DoneStep slug={slug} name={client.name} placed={placed} coverage={coveragePercent(plan)} sites={placed ? Math.max(1, client.sites) : client.sites} verified={verified} />;
  else body = <p role="status">Loading</p>;

  return (
    <div className="wizard">
      {client && <p className="crumbs"><Link to={`/clients/${encodeURIComponent(client.slug)}`}>Back to client</Link></p>}
      <h1>{title}</h1>
      <ol className="steps" aria-label="Onboarding steps">
        {STEPS.map((s) => (
          <li key={s.id} aria-current={s.id === (step === "plan" ? "profile" : step) ? "step" : undefined}>{s.label}</li>
        ))}
      </ol>
      <div key={step}>{body}</div>
    </div>
  );
}
