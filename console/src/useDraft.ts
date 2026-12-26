import { useCallback, useState } from "react";

/** Whether two values the server sent say the same: a reload sends every value again as a new object. */
const same = (a: unknown, b: unknown) => Object.is(a, b) || (typeof a === "object" && typeof b === "object" && JSON.stringify(a) === JSON.stringify(b));

/** A form's draft of a value the server sent. It starts from that value and starts again from it whenever the server
 * sends another one (a reload with new data), set while rendering rather than in an effect after it: an effect that ran
 * after a fast first keystroke put the server's value back over what was typed (the Settings race on CI). A reload
 * that brings the same value keeps the draft: saving one setting reloads them all, and must not take what is typed in
 * another (C8). `saved`, called when this draft itself was saved, takes the next answer whatever it says, so a secret
 * leaves its field. */
export function useDraft<S, D = S>(source: S, from: (source: S) => D = (s) => s as unknown as D) {
  const [state, setState] = useState(() => ({ source, draft: from(source), saved: false }));
  let current = state;
  if (!Object.is(state.source, source)) {
    current = { source, draft: same(state.source, source) && !state.saved ? state.draft : from(source), saved: false };
    setState(current);
  }
  const setDraft = useCallback((draft: D) => setState((s) => ({ ...s, draft })), []);
  const saved = useCallback(() => setState((s) => ({ ...s, saved: true })), []);
  return [current.draft, setDraft, saved] as const;
}
