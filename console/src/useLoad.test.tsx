import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { useLoad } from "./useLoad";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function Probe({ path, onReload }: { path: string; onReload: (reload: () => void) => void }) {
  const { result, reload } = useLoad<{ n: number }>(path);
  onReload(reload);
  return <p data-testid="state">{result.state === "ready" ? `ready ${result.data.n}` : result.state}</p>;
}

test("a reload keeps the data on screen until the new answer arrives (UI-195, UI-136)", async () => {
  let release: (r: Response) => void = () => {};
  let n = 0;
  vi.stubGlobal("fetch", vi.fn(() => {
    n += 1;
    const body = new Response(JSON.stringify({ n }), { status: 200 });
    return n === 1 ? Promise.resolve(body) : new Promise<Response>((resolve) => { release = () => resolve(body); });
  }));
  let reload = () => {};
  render(<Probe path="/thing" onReload={(r) => (reload = r)} />);
  expect((await screen.findByText("ready 1")).textContent).toBe("ready 1");
  act(() => reload());
  // While the reload is in flight, what was drawn from the data stays: a form, a "Saved" note, new recovery codes.
  await new Promise((r) => setTimeout(r, 20));
  expect(screen.getByTestId("state").textContent).toBe("ready 1");
  await act(async () => release(new Response()));
  expect((await screen.findByText("ready 2")).textContent).toBe("ready 2");
});

test("a new path starts from loading: one client's data never shows under another's URL", async () => {
  vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));
  const { rerender } = render(<Probe path="/a" onReload={() => {}} />);
  rerender(<Probe path="/b" onReload={() => {}} />);
  expect(screen.getByTestId("state").textContent).toBe("loading");
});
