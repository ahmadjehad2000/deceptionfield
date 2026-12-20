import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { LlmReplies } from "./LlmReplies";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("an admin turns replies off for the client", async () => {
  let on = true;
  const calls = stub((c) => {
    if (c.path !== "/clients/acme/llm-replies") return undefined;
    if (c.method === "PUT") on = c.body.on;
    return json(200, { on, active: on, provider: "local", reason: on ? "" : "This client opted out" });
  });
  render(<LlmReplies slug="acme" canAct />);
  const box = await screen.findByRole("checkbox", { name: "Decoys answer with the self-hosted model" });
  expect(screen.getByText(/written by local/)).toBeTruthy();
  fireEvent.click(box);
  await waitFor(() => expect(screen.getByText("This client opted out")).toBeTruthy());
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ on: false }]);
});

test("without a self-hosted provider a viewer reads why", async () => {
  stub((c) => (c.path === "/clients/acme/llm-replies"
    ? json(200, { on: true, active: false, provider: null, reason: "No self-hosted AI provider is set" }) : undefined));
  render(<LlmReplies slug="acme" canAct={false} />);
  expect(await screen.findByText("Decoys answer from their scripts.")).toBeTruthy();
  expect(screen.getByText("No self-hosted AI provider is set")).toBeTruthy();
});
