import { Navigate, useNavigate } from "react-router-dom";
import { AdminStep } from "./setup/AdminStep";
import { AlertStep } from "./setup/AlertStep";
import { BrandStep } from "./setup/BrandStep";
import { FinishStep } from "./setup/FinishStep";
import { ModeStep } from "./setup/ModeStep";
import { usePageTitle } from "../title";
import { LOGIN, STEPS, useSetup, type StepId } from "./setup/useSetup";

export function Setup() {
  const navigate = useNavigate();
  usePageTitle("Set up");
  const { session, setup, org, step, setStep, failed, retry, saveOrg, adminCreated, complete, signingIn } = useSetup();

  if (failed)
    return (
      <div role="alert">
        <p>Setup could not be loaded. Check the connection and try again.</p>
        <button onClick={retry}>Retry</button>
      </div>
    );
  if (!setup) return <p role="status">Loading</p>;
  if (setup.complete) return <Navigate to="/" replace />;

  if (signingIn) return <p role="status">Signing you in</p>;

  const needsLogin = setup.admin_created && step !== "admin";
  if (needsLogin && session.status === "anonymous")
    return (
      <p>
        An administrator already exists. <a href={LOGIN}>Sign in</a> to continue setup.
      </p>
    );
  if (needsLogin && session.status === "forbidden") return <p role="alert">You do not have access to setup.</p>;
  if (needsLogin && session.status === "failed")
    return (
      <div role="alert">
        <p>The console could not load your session.</p>
        <button onClick={session.reload}>Retry</button>
      </div>
    );

  const go = (id: StepId) => () => setStep(id);
  let body = <p role="status">Loading</p>;
  if (step === "admin") body = <AdminStep onDone={adminCreated} />;
  else if (org && step === "mode") body = <ModeStep org={org} save={saveOrg} onNext={go("brand")} />;
  else if (org && step === "brand") body = <BrandStep org={org} save={saveOrg} onNext={go("alert")} onBack={go("mode")} />;
  else if (org && step === "alert") body = <AlertStep org={org} save={saveOrg} onNext={go("finish")} onBack={go("brand")} />;
  else if (org && step === "finish") body = <FinishStep complete={complete} single={org.mode === "single"} onBack={go("alert")} onDone={(to) => navigate(to)} />;

  return (
    <div className="wizard">
      <h1>Set up</h1>
      <ol className="steps" aria-label="Setup steps">
        {STEPS.map((s) => (
          <li key={s.id} aria-current={s.id === step ? "step" : undefined}>
            {s.label}
          </li>
        ))}
      </ol>
      {body}
    </div>
  );
}
