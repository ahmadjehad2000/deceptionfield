import { useEffect } from "react";
import { Outlet } from "react-router-dom";
import { goToLogin } from "../api/client";
import { useSession } from "../session";

/** Wraps routes that need a login. Public routes (setup, invitation accept) stay outside it. */
export function RequireSession() {
  const { status, reload } = useSession();

  useEffect(() => {
    if (status === "anonymous") goToLogin();
  }, [status]);

  if (status === "ready") return <Outlet />;
  if (status === "forbidden") return <p role="alert">You do not have access to the console.</p>;
  if (status === "failed")
    return (
      <div role="alert">
        <p>The console could not load your session. Check the connection and try again.</p>
        <button onClick={reload}>Retry</button>
      </div>
    );
  return <p role="status">Loading</p>;
}
