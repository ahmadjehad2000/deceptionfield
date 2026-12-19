import type { DestinationType, NoticeEvent, Severity } from "../api/types";

/** What the form holds while a destination is edited: text as typed, turned into options on save. */
export interface Draft {
  previous: number; // the revision being edited; 0 for a new destination
  name: string;
  profile: string;
  type: DestinationType | ""; // the chosen profile's type; "" until a profile is chosen
  enabled: boolean;
  min_severity: Severity;
  events: NoticeEvent[];
  clients: string; // org scope: client slugs separated by commas; empty means every client
  values: Record<string, string | boolean>; // the type's own fields, by key
}

export type EditorState =
  | { step: "idle" }
  | { step: "editing" | "saving"; draft: Draft }
  | { step: "failed"; draft: Draft; message: string };

export type EditorEvent =
  | { type: "edit"; draft: Draft }
  | { type: "change"; patch: Partial<Draft> }
  | { type: "save" }
  | { type: "saved" }
  | { type: "failed"; message: string }
  | { type: "cancel" };

/** One destination edited at a time. An event that does not apply to the current step returns the same state object. */
export function editorReducer(state: EditorState, event: EditorEvent): EditorState {
  switch (event.type) {
    case "edit":
      return state.step === "idle" ? { step: "editing", draft: event.draft } : state;
    case "change":
      return state.step === "editing" || state.step === "failed" ? { step: "editing", draft: { ...state.draft, ...event.patch } } : state;
    case "save":
      return state.step === "editing" || state.step === "failed" ? { step: "saving", draft: state.draft } : state;
    case "saved":
      return state.step === "saving" ? { step: "idle" } : state;
    case "failed":
      return state.step === "saving" ? { step: "failed", draft: state.draft, message: event.message } : state;
    case "cancel":
      return state.step === "editing" || state.step === "failed" ? { step: "idle" } : state;
  }
}
