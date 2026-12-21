import { useEffect, useState } from "react";
import { Navigate, Outlet } from "react-router-dom";
import { api } from "../api/client";
import type { SetupStatus } from "../api/types";
import { useSession } from "../session";

/** Sends MSSP administrators to the setup wizard until setup is complete. Anyone else uses the console meanwhile,
 * under a notice (UI-018): setup only settles the organization's own details, and every page asks the server what
 * the person may see, so locking them out behind a step only an administrator can take helps no one. */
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
  if (state === "incomplete" && me?.org_role !== "mssp_admin")
    return (
      <>
        <p role="status" className="org-banner">
          Setup is not finished: an MSSP administrator still has to complete it. Some pages may be empty until then.
        </p>
        <Outlet />
      </>
    );
  if (state === "incomplete") return <Navigate to="/setup" replace />;
  return <Outlet />;
}
