import { useEffect, useRef, useState } from "react";

/** One request at a time per step: a ref lock (state alone would let a fast double click through). */
export function useSaving() {
  const lock = useRef(false);
  const [busy, setBusy] = useState(false);
  async function run<T>(work: () => Promise<T>): Promise<T | undefined> {
    if (lock.current) return undefined;
    lock.current = true;
    setBusy(true);
    try {
      return await work();
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  return { busy, run };
}

/**
 * Focus handling for a step: the heading takes focus when the step appears, and
 * `problem()` moves focus to the first invalid field (or the form-level alert) once errors are rendered.
 */
export function useStepFocus() {
  const heading = useRef<HTMLHeadingElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    heading.current?.focus();
  }, []);
  useEffect(() => {
    if (attempt) root.current?.querySelector<HTMLElement>('[aria-invalid="true"], [data-problem]')?.focus();
  }, [attempt]);

  return { heading, root, problem: () => setAttempt((n) => n + 1) };
}
