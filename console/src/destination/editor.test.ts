import { expect, test } from "vitest";
import { editorReducer, type Draft, type EditorEvent, type EditorState } from "./editor";

const DRAFT: Draft = { previous: 7, name: "soc-mail", profile: "smtp", type: "email", enabled: true, min_severity: "low", events: ["opened"], clients: "", values: { to: "a@example.com" } };
const EVENTS: EditorEvent[] = [{ type: "edit", draft: { ...DRAFT, name: "other" } }, { type: "change", patch: { name: "x" } }, { type: "save" }, { type: "saved" }, { type: "failed", message: "no" }, { type: "cancel" }];
const LEGAL: Record<EditorState["step"], EditorEvent["type"][]> = { idle: ["edit"], editing: ["change", "save", "cancel"], saving: ["saved", "failed"], failed: ["change", "save", "cancel"] };

test("an event that does not apply returns the same state, and a refused save keeps the draft", () => {
  const states: EditorState[] = [{ step: "idle" }, { step: "editing", draft: DRAFT }, { step: "saving", draft: DRAFT }, { step: "failed", draft: DRAFT, message: "old" }];
  for (const state of states)
    for (const event of EVENTS) {
      const next = editorReducer(state, event);
      if (LEGAL[state.step].includes(event.type)) expect(next, `${state.step} + ${event.type}`).not.toBe(state);
      else expect(next, `${state.step} + ${event.type}`).toBe(state);
    }

  const failed = editorReducer({ step: "saving", draft: DRAFT }, { type: "failed", message: "Changed by someone else" });
  expect(failed).toEqual({ step: "failed", draft: DRAFT, message: "Changed by someone else" });
  // The draft survives the refusal, takes further edits and can be sent again.
  const edited = editorReducer(failed, { type: "change", patch: { enabled: false } });
  expect(edited).toEqual({ step: "editing", draft: { ...DRAFT, enabled: false } });
  expect(editorReducer(failed, { type: "save" })).toEqual({ step: "saving", draft: DRAFT });
});
