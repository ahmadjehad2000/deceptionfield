import { useCallback, useState } from "react";

/** A form's draft of a value the server sent. It starts from that value and starts again from it whenever the server
 * sends another (a reload with new data), set while rendering rather than in an effect after it: an effect that ran
 * after a fast first keystroke put the server's value back over what was typed (the Settings race on CI). */
export function useDraft<S, D = S>(source: S, from: (source: S) => D = (s) => s as unknown as D) {
  const [state, setState] = useState(() => ({ source, draft: from(source) }));
  let current = state;
  if (!Object.is(state.source, source)) {
    current = { source, draft: from(source) };
    setState(current);
  }
  const setDraft = useCallback((draft: D) => setState((s) => ({ source: s.source, draft })), []);
  return [current.draft, setDraft] as const;
}
