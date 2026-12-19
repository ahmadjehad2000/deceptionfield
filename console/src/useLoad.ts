import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "./api/client";

export type Loaded<T> = { state: "loading" } | { state: "ready"; data: T } | { state: "error"; status: number | null; message: string };

/** GET a path; `reload` fetches again. Late answers for an old path are ignored. */
export function useLoad<T>(path: string | null) {
  const [held, setHeld] = useState<{ path: string | null; value: Loaded<T> }>({ path, value: { state: "loading" } });
  const setResult = (value: Loaded<T>) => setHeld({ path, value });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (path === null) return;
    let live = true;
    setResult({ state: "loading" });
    api<T>("GET", path).then(
      (data) => live && setResult({ state: "ready", data }),
      (error) => {
        if (!live) return;
        const status = error instanceof ApiError ? error.status : null;
        setResult({ state: "error", status, message: error instanceof ApiError && typeof error.detail === "string" ? error.detail : "The request failed." });
      },
    );
    return () => {
      live = false;
    };
  }, [path, tick]);
  const reload = useCallback(() => setTick((n) => n + 1), []);
  // An answer for another path is never shown: the old client's data must not render under a new URL.
  const result: Loaded<T> = held.path === path ? held.value : { state: "loading" };
  return { result, reload };
}
