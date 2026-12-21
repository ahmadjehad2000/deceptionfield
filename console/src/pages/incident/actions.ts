import type { IncidentState, ResolveReason } from "../../api/types";
import { RESOLVE_REASON } from "../../labels";

export type IncidentAction = "acknowledge" | "resolve" | "reopen";

/** Which actions a person can take on an incident in each state. A resolved one a person reopens, or a later finding. */
export const ACTIONS: Record<IncidentState, IncidentAction[]> = {
  open: ["acknowledge", "resolve"],
  acknowledged: ["resolve"],
  resolved: ["reopen"],
};

/** The reasons an incident can be resolved with, in the order offered; the words are the shared ones (labels.ts). */
export const REASONS: { value: ResolveReason; label: string }[] = (Object.keys(RESOLVE_REASON) as ResolveReason[]).map((value) => ({ value, label: RESOLVE_REASON[value] }));

export type ActionState =
  | { step: "idle"; focus?: "trigger" } // focus: Cancel returns focus to the Resolve button
  | { step: "choosing"; reason: ResolveReason | ""; error?: string } // error: the last resolve was refused; the reason stays picked
  | { step: "saving"; event: IncidentAction; reason?: ResolveReason }
  | { step: "settling"; after: object } // the move succeeded; the buttons stay off until an answer other than `after` (the one on screen when it succeeded) arrives
  | { step: "failed"; message: string };

export type ActionEvent =
  | { type: "acknowledge" }
  | { type: "reopen" }
  | { type: "startResolve" }
  | { type: "pick"; reason: ResolveReason | "" }
  | { type: "confirm" }
  | { type: "cancel" }
  | { type: "done"; after: object }
  | { type: "settled" }
  | { type: "sync"; allowed: IncidentAction[] }
  | { type: "failed"; message: string };

/** One move at a time. An event that does not apply to the current step returns the same state object. */
export function actionReducer(state: ActionState, event: ActionEvent): ActionState {
  switch (event.type) {
    case "acknowledge":
    case "reopen":
      return state.step === "idle" || state.step === "failed" ? { step: "saving", event: event.type } : state;
    case "startResolve":
      return state.step === "idle" || state.step === "failed" ? { step: "choosing", reason: "" } : state;
    case "pick":
      return state.step === "choosing" ? { ...state, reason: event.reason } : state;
    case "confirm":
      return state.step === "choosing" && state.reason !== "" ? { step: "saving", event: "resolve", reason: state.reason } : state;
    case "cancel":
      return state.step === "choosing" || state.step === "failed" ? { step: "idle", focus: "trigger" } : state;
    case "done":
      return state.step === "saving" ? { step: "settling", after: event.after } : state;
    case "settled":
      return state.step === "settling" ? { step: "idle" } : state;
    case "sync":
      // The reloaded incident no longer allows resolving: leave the chooser, keeping a refusal in view.
      if (state.step !== "choosing" || event.allowed.includes("resolve")) return state;
      return state.error ? { step: "failed", message: state.error } : { step: "idle" };
    case "failed":
      if (state.step !== "saving") return state;
      return state.event === "resolve" && state.reason ? { step: "choosing", reason: state.reason, error: event.message } : { step: "failed", message: event.message };
  }
}
