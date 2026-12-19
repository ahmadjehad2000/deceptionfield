import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Org, SetupStatus } from "../../api/types";
import { useSession } from "../../session";

export type StepId = "admin" | "mode" | "brand" | "alert" | "finish";
export const STEPS: { id: StepId; label: string }[] = [
  { id: "admin", label: "Admin" },
  { id: "mode", label: "Mode" },
  { id: "brand", label: "Brand" },
  { id: "alert", label: "Alert channel" },
  { id: "finish", label: "Finish" },
];

const DEFAULT_ORG_NAME = "Default organization";
export const LOGIN = "/login/?next=" + encodeURIComponent("/app/setup");

/** Where a reload should land, judged only from what the server has already stored. */
function resumeStep(org: Org): StepId {
  if (org.name === DEFAULT_ORG_NAME) return "mode";
  if (!org.branding.display_name) return "brand";
  return "alert";
}

export function messageOf(error: unknown): string {
  if (error instanceof ApiError && typeof error.detail === "string") return error.detail;
  return "Could not reach the manager. Try again.";
}

export function useSetup() {
  const session = useSession();
  const [setup, setSetup] = useState<SetupStatus | null>(null);
  const [org, setOrg] = useState<Org | null>(null);
  const [step, setStep] = useState<StepId | null>(null);
  const [failed, setFailed] = useState(false);
  const [tick, setTick] = useState(0);
  const orgRequested = useRef(false);
  // After redeeming the code the session is briefly stale (anonymous); hold on "signing in" until /me has answered again.
  const [signin, setSignin] = useState<"none" | "waiting" | "seen">("none");

  const retry = useCallback(() => {
    setFailed(false);
    orgRequested.current = false;
    setTick((n) => n + 1);
  }, []);

  useEffect(() => {
    let live = true;
    api<SetupStatus>("GET", "/setup")
      .then((s) => {
        if (!live) return;
        setSetup(s);
        if (!s.admin_created) setStep((cur) => cur ?? "admin");
      })
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [tick]);

  // Once an admin exists and this browser is signed in, read the organization to find the resume point.
  const ready = !!setup && !setup.complete && setup.admin_created && session.status === "ready";
  useEffect(() => {
    if (!ready || orgRequested.current) return;
    orgRequested.current = true;
    api<Org>("GET", "/org")
      .then((o) => {
        setOrg(o);
        setStep((cur) => (cur && cur !== "admin" ? cur : resumeStep(o)));
      })
      .catch((error) => {
        // A 401 has already sent the browser to sign in (api client).
        if (!(error instanceof ApiError && error.status === 401)) setFailed(true);
      });
  }, [ready]);

  /** Turns a failed call into text for the screen; a 401 sends the user to sign in. */
  const explain = useCallback((error: unknown): string => {
    if (error instanceof ApiError && error.status === 401) {
      return "Your session has ended. Sign in again.";
    }
    if (error instanceof ApiError && typeof error.detail !== "string") return "The manager refused those values. Check them and try again.";
    return messageOf(error);
  }, []);

  /** Saves part of the organization. Resolves to an error message, or null on success. */
  const saveOrg = useCallback(
    async (patch: Record<string, unknown>): Promise<string | null> => {
      try {
        setOrg(await api<Org>("PATCH", "/org", patch));
        return null;
      } catch (error) {
        return explain(error);
      }
    },
    [explain],
  );

  const adminCreated = useCallback(() => {
    setSetup((s) => (s ? { ...s, admin_created: true } : s));
    setStep("mode");
    setSignin("waiting");
    session.reload();
  }, [session]);

  const complete = useCallback(async (): Promise<string | null> => {
    try {
      await api("POST", "/setup/complete");
      // The session read the organization before the wizard changed its mode and name: read it again.
      session.reload();
      return null;
    } catch (error) {
      return explain(error);
    }
  }, [explain, session]);

  useEffect(() => {
    if (signin === "waiting" && session.status === "loading") setSignin("seen");
    else if (signin === "seen" && session.status !== "loading") setSignin("none");
  }, [signin, session.status]);

  return { session, setup, org, step, setStep, failed, retry, saveOrg, adminCreated, complete, signingIn: signin !== "none" };
}
