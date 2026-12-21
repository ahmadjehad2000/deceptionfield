import { expect, test } from "vitest";
import { ACTIONS, actionReducer, type ActionState } from "./actions";

test("each state offers its actions", () => {
  expect(ACTIONS).toEqual({ open: ["acknowledge", "resolve"], acknowledged: ["resolve"], resolved: ["reopen"] });
});

test("the happy paths", () => {
  const idle: ActionState = { step: "idle" };
  expect(actionReducer(idle, { type: "acknowledge" })).toEqual({ step: "saving", event: "acknowledge" });
  const choosing = actionReducer(idle, { type: "startResolve" });
  expect(choosing).toEqual({ step: "choosing", reason: "" });
  const picked = actionReducer(choosing, { type: "pick", reason: "benign" });
  expect(actionReducer(picked, { type: "confirm" })).toEqual({ step: "saving", event: "resolve", reason: "benign" });
  expect(actionReducer(picked, { type: "cancel" })).toEqual({ step: "idle", focus: "trigger" });
  const saving = { step: "saving", event: "resolve", reason: "benign" } as const;
  const seen = {};
  const settling = actionReducer(saving, { type: "done", after: seen });
  expect(settling).toEqual({ step: "settling", after: seen });
  expect(actionReducer(settling, { type: "settled" })).toEqual(idle);
  const failed = actionReducer({ step: "saving", event: "acknowledge" }, { type: "failed", message: "no" });
  expect(failed).toEqual({ step: "failed", message: "no" });
  expect(actionReducer(failed, { type: "startResolve" })).toEqual({ step: "choosing", reason: "" });
  expect(actionReducer(failed, { type: "cancel" })).toEqual({ step: "idle", focus: "trigger" });
  // A refused resolve goes back to choosing with the reason kept.
  const refused = actionReducer(saving, { type: "failed", message: "no" });
  expect(refused).toEqual({ step: "choosing", reason: "benign", error: "no" });
  expect(actionReducer(refused, { type: "confirm" })).toEqual({ step: "saving", event: "resolve", reason: "benign" });
});

test("illegal events return the same state", () => {
  const idle: ActionState = { step: "idle" };
  for (const e of [{ type: "pick", reason: "benign" }, { type: "confirm" }, { type: "cancel" }, { type: "done", after: {} }, { type: "failed", message: "x" }] as const)
    expect(actionReducer(idle, e)).toBe(idle);
  const choosing: ActionState = { step: "choosing", reason: "" };
  expect(actionReducer(choosing, { type: "confirm" })).toBe(choosing); // no reason yet
  expect(actionReducer(choosing, { type: "acknowledge" })).toBe(choosing);
  expect(actionReducer(choosing, { type: "done", after: {} })).toBe(choosing);
  const saving: ActionState = { step: "saving", event: "acknowledge" };
  for (const e of [{ type: "acknowledge" }, { type: "startResolve" }, { type: "pick", reason: "benign" }, { type: "confirm" }, { type: "cancel" }] as const)
    expect(actionReducer(saving, e)).toBe(saving);
  const failed: ActionState = { step: "failed", message: "x" };
  expect(actionReducer(failed, { type: "done", after: {} })).toBe(failed);
});

test("sync leaves the chooser when resolving is no longer allowed, keeping a refusal in view", () => {
  const choosing: ActionState = { step: "choosing", reason: "benign" };
  expect(actionReducer(choosing, { type: "sync", allowed: ["resolve"] })).toBe(choosing);
  expect(actionReducer(choosing, { type: "sync", allowed: [] })).toEqual({ step: "idle" });
  expect(actionReducer({ ...choosing, error: "no" }, { type: "sync", allowed: [] })).toEqual({ step: "failed", message: "no" });
  const idle: ActionState = { step: "idle" };
  expect(actionReducer(idle, { type: "sync", allowed: [] })).toBe(idle);
  const settling: ActionState = { step: "settling", after: {} };
  for (const e of [{ type: "acknowledge" }, { type: "startResolve" }, { type: "cancel" }, { type: "done", after: {} }] as const) expect(actionReducer(settling, e)).toBe(settling);
});
