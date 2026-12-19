import { useEffect, useState } from "react";
import { Navigate, Outlet } from "react-router-dom";
import { api } from "../api/client";
import type { SetupStatus } from "../api/types";
import { useSession } from "../session";

/** Sends administrators to the setup wizard until setup is complete; anyone else is told to wait for one. */
export function SetupGate() {
  const { me } = useSession();
  const [state, setState] = useState<"checking" | "incomplete" | "open">("checking");

  useEffect(() => {
    let live = true;
    api<SetupStatus>("GET", "/setup")
      .then((s) => live && setState(s.complete ? "open" : "incomplete"))
      // If the check itself fails, do not lock the user out of the console.
      .catch(() => live && setState("open"));
    return () => {
      live = false;
    };
  }, []);

  if (state === "checking") return <p role="status">Loading</p>;
  if (state === "incomplete" && me?.org_role !== "mssp_admin") return <p role="alert">An administrator must finish setting up deceptionfield.</p>;
  if (state === "incomplete") return <Navigate to="/setup" replace />;
  return <Outlet />;
}
