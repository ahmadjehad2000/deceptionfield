import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { json, stub } from "../test/stub";
import { StepUp } from "./StepUp";

// OPS-153: an install-settings change needs a second factor from the last 15 minutes. A refused change opens the
// dialog once, the code goes to POST /me/mfa/step-up, and the change is sent again; Cancel keeps the refusal.
const REFUSED = { detail: "Confirm with your second factor: install settings change only within 15 minutes of it", code: "step_up_required" };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function settingsWithStepUp(stale: { value: boolean }) {
  return stub((c) => {
    if (c.method === "PUT" && c.path === "/settings/keys/fetch.enabled") return stale.value ? json(403, REFUSED) : json(200, { key: "fetch.enabled", value: true });
    if (c.method === "POST" && c.path === "/me/mfa/step-up") {
      if (c.body.code !== "123456") return json(400, { detail: "That code does not match." });
      stale.value = false;
      return json(200, { until: 0 });
    }
    return undefined;
  });
}

test("a refused change asks for a code once, then is sent again", async () => {
  const stale = { value: true };
  const calls = settingsWithStepUp(stale);
  render(<StepUp />);
  let saved: unknown;
  let other: unknown;
  act(() => {
    void api("PUT", "/settings/keys/fetch.enabled", { value: true }).then((v) => (saved = v));
    void api("PUT", "/settings/keys/fetch.enabled", { value: true }).then((v) => (other = v));
  });
  const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });
  expect(dialog.textContent).toContain("within 15 minutes");
  expect(screen.getAllByRole("dialog")).toHaveLength(1); // Two refused changes, one question.
  fireEvent.change(screen.getByLabelText(/authenticator app/), { target: { value: "000000" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
  expect((await screen.findByRole("alert")).textContent).toContain("does not match");
  fireEvent.change(screen.getByLabelText(/authenticator app/), { target: { value: "123456" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(saved).toEqual({ key: "fetch.enabled", value: true }));
  await waitFor(() => expect(other).toEqual({ key: "fetch.enabled", value: true }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(calls.filter((c) => c.path === "/me/mfa/step-up").map((c) => c.body.code)).toEqual(["000000", "123456"]);
});

test("cancelling keeps the change refused with the manager's reason", async () => {
  settingsWithStepUp({ value: true });
  render(<StepUp />);
  let failure: unknown;
  act(() => {
    void api("PUT", "/settings/keys/fetch.enabled", { value: true }).catch((e) => (failure = e));
  });
  await screen.findByRole("dialog");
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(failure).toBeInstanceOf(ApiError));
  expect((failure as ApiError).status).toBe(403);
  expect((failure as ApiError).message).toContain("within 15 minutes");
});

test("without the dialog mounted, the refusal is returned as is", async () => {
  settingsWithStepUp({ value: true });
  await expect(api("PUT", "/settings/keys/fetch.enabled", { value: true })).rejects.toMatchObject({ status: 403 });
});
