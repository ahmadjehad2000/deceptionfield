import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError } from "./api/client";
import type { Me, Org } from "./api/types";

export type SessionStatus = "loading" | "anonymous" | "ready" | "forbidden" | "failed";
interface Session {
  me: Me | null;
  org: Org | null;
  status: SessionStatus;
  reload: () => void;
}

const Context = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<Omit<Session, "reload">>({ me: null, org: null, status: "loading" });
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => {
    setState((s) => ({ ...s, status: "loading" }));
    setTick((n) => n + 1);
  }, []);

  useEffect(() => {
    let live = true;
    const settle = (next: Omit<Session, "reload">) => live && setState(next);
    (async () => {
      let me: Me;
      try {
        me = await api<Me>("GET", "/me");
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) settle({ me: null, org: null, status: "anonymous" });
        else if (error instanceof ApiError && error.status === 403) settle({ me: null, org: null, status: "forbidden" });
        else settle({ me: null, org: null, status: "failed" });
        return;
      }
      // Only an MSSP admin may read the organization; losing it must not lose the session.
      let org: Org | null = null;
      if (me.org_role === "mssp_admin") org = await api<Org>("GET", "/org").catch(() => null);
      settle({ me, org, status: "ready" });
    })();
    return () => {
      live = false;
    };
  }, [tick]);

  const value = useMemo(() => ({ ...state, reload }), [state, reload]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useSession(): Session {
  const value = useContext(Context);
  if (!value) throw new Error("useSession needs a SessionProvider");
  return value;
}
