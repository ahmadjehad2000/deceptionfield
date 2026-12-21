import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, test } from "vitest";
import { useDraft } from "./useDraft";

function Field({ value }: { value: string | null }) {
  const [draft, setDraft] = useDraft(value, (v) => v ?? "");
  return <input aria-label="Field" value={draft} onChange={(e) => setDraft(e.target.value)} />;
}

/** Renders for longer than React's 5 ms slice, so the scheduler yields after the commit and the new field's
 * effects wait for a later task: what a busy CI runner did to the Settings page. */
function Slow() {
  const end = performance.now() + 30;
  while (performance.now() < end);
  return null;
}

/** The field appears when the data arrives, outside any act(), as a fetched page's form does. */
function Page() {
  const [ready, setReady] = useState(false);
  useEffect(() => {
    setTimeout(() => setReady(true), 0);
  }, []);
  return ready ? <><Slow /><Field value={null} /></> : null;
}

afterEach(cleanup);

test("a value typed as soon as the field appears is kept", async () => {
  const flag = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean };
  const before = flag.IS_REACT_ACT_ENVIRONMENT;
  flag.IS_REACT_ACT_ENVIRONMENT = false; // Real scheduling: no act() to flush effects for us.
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  try {
    const typed = new Promise<HTMLInputElement>((resolve) => {
      // A DOM change is seen in the microtask after React's commit, before its deferred effects: as findBy* sees it.
      const watch = new MutationObserver(() => {
        const input = host.querySelector("input");
        if (!input) return;
        watch.disconnect();
        const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
        set.call(input, "https://df.example");
        input.dispatchEvent(new Event("input", { bubbles: true }));
        resolve(input);
      });
      watch.observe(host, { childList: true, subtree: true });
    });
    root.render(<Page />);
    const input = await typed;
    await new Promise((r) => setTimeout(r, 100)); // Every effect has run by now.
    expect(input.value).toBe("https://df.example");
  } finally {
    root.unmount();
    host.remove();
    flag.IS_REACT_ACT_ENVIRONMENT = before;
  }
});

test("a reload with the same value keeps the draft, a new value replaces it", () => {
  const { rerender } = render(<Field value="a" />);
  const input = screen.getByLabelText("Field") as HTMLInputElement;
  fireEvent.change(input, { target: { value: "typed" } });
  rerender(<Field value="a" />);
  expect(input.value).toBe("typed");
  rerender(<Field value="b" />);
  expect(input.value).toBe("b");
  fireEvent.change(input, { target: { value: "typed again" } });
  expect(input.value).toBe("typed again");
  rerender(<Field value={null} />);
  expect(input.value).toBe("");
});
