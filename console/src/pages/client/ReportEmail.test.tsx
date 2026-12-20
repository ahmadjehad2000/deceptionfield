import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { ReportEmail } from "./Reports";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("an admin saves recipients, one per line", async () => {
  let recipients: string[] = [];
  const calls = stub((c) => {
    if (c.path !== "/clients/acme/reports/email") return undefined;
    if (c.method === "PUT") recipients = c.body.recipients;
    return json(200, { recipients, destination: "ops-mail" });
  });
  render(<ReportEmail slug="acme" canEdit />);
  const box = await screen.findByLabelText("Send each monthly report to");
  fireEvent.change(box, { target: { value: "it@acme.example\n soc@acme.example ,\n" } });
  fireEvent.click(screen.getByRole("button", { name: "Save recipients" }));
  expect(await screen.findByText("Saved.")).toBeTruthy();
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ recipients: ["it@acme.example", "soc@acme.example"] }]);
});

test("the server's refusal is shown, and no destination is said plainly", async () => {
  stub((c) => {
    if (c.path !== "/clients/acme/reports/email") return undefined;
    return c.method === "PUT" ? json(400, { detail: "Not an email address: nope" }) : json(200, { recipients: [], destination: null });
  });
  render(<ReportEmail slug="acme" canEdit />);
  expect(await screen.findByText(/until an administrator names an email destination/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Send each monthly report to"), { target: { value: "nope" } });
  fireEvent.click(screen.getByRole("button", { name: "Save recipients" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Not an email address: nope");
});
