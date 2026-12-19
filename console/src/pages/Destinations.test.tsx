import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { Destination } from "../api/types";
import { SessionProvider } from "../session";
import { json, stub, type Call } from "../test/stub";
import { Destinations } from "./Destinations";

const MAIL: Destination = {
  id: 7, scope: "org", client: null, name: "soc-mail", type: "email", profile: "smtp", enabled: true, actor: "boss", created: "2030-01-01T00:00:00Z", last_probe: null,
  options: { filter: { min_severity: "medium", events: ["opened", "raised"], clients: [] }, to: ["soc@example.com"] },
};
const PROFILES = [{ name: "smtp", type: "email" }, { name: "cw", type: "connectwise" }];

function serve(rows: Destination[], over: (c: Call) => Response | undefined = () => undefined) {
  return (c: Call) =>
    over(c) ?? (c.path === "/destinations" && c.method === "GET" ? json(200, rows) : c.path === "/destination-profiles?scope=org" ? json(200, PROFILES) : undefined);
}
function renderPage() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/destinations"]}>
        <Routes>
          <Route path="/destinations" element={<Destinations />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the form shows the chosen profile's fields and no other type's", async () => {
  stub(serve([]));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Add a destination" }));
  expect(screen.queryByLabelText("Minimum severity")).toBeNull(); // nothing type-specific before a profile is chosen
  await screen.findByRole("option", { name: "cw (ConnectWise)" });

  fireEvent.change(screen.getByLabelText("Profile"), { target: { value: "smtp" } });
  expect(screen.getByLabelText("Recipients")).toBeTruthy();
  expect(screen.queryByLabelText("Board ID")).toBeNull();
  // A chat or mail destination hears what needs attention; a ticket mirrors every move.
  expect((screen.getByLabelText("Resolved") as HTMLInputElement).checked).toBe(false);

  fireEvent.change(screen.getByLabelText("Profile"), { target: { value: "cw" } });
  expect(screen.getByLabelText("Board ID")).toBeTruthy();
  expect(screen.queryByLabelText("Recipients")).toBeNull();
  expect((screen.getByLabelText("Resolved") as HTMLInputElement).checked).toBe(true);
});

test("save posts the revision edited and the options; a 409 keeps the draft with the server's words, and it can be sent again", async () => {
  let answers = 0;
  const calls = stub(
    serve([MAIL], (c) => (c.method === "POST" && c.path === "/destinations" ? (answers++ === 0 ? json(409, { detail: "Someone else changed soc-mail" }) : json(201, { ...MAIL, id: 8 })) : undefined)),
  );
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Edit soc-mail" }));
  await screen.findByRole("option", { name: "smtp (Email)" });
  fireEvent.change(screen.getByLabelText("Recipients"), { target: { value: "soc@example.com, lead@example.com" } });
  fireEvent.click(screen.getByRole("button", { name: "Save destination" }));

  expect((await screen.findByRole("alert")).textContent).toBe("Someone else changed soc-mail");
  expect((screen.getByLabelText("Recipients") as HTMLInputElement).value).toBe("soc@example.com, lead@example.com");
  const posts = () => calls.filter((c) => c.method === "POST");
  expect(posts()[0].body).toEqual({
    scope: "org", client: null, name: "soc-mail", profile: "smtp", enabled: true, previous: 7,
    options: { filter: { min_severity: "medium", events: ["opened", "raised"], clients: [] }, to: ["soc@example.com", "lead@example.com"] },
  });

  fireEvent.click(screen.getByRole("button", { name: "Save destination" }));
  await waitFor(() => expect(screen.queryByRole("form")).toBeNull());
  expect(posts()).toHaveLength(2);
});
