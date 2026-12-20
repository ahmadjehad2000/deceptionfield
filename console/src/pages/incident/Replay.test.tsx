import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { SessionReplay, screenAt, timeline, type CastFrame } from "./Replay";

const FRAMES: CastFrame[] = [
  { t: 0, k: "o", d: "Welcome\r\n" }, { t: 5, k: "o", d: "root@web01:~# " }, { t: 60000, k: "i", d: "uname -a" },
  { t: 60010, k: "o", d: "Linux web01\r\n" }, { t: 60020, k: "o", d: "<img src=x onerror=alert(1)>" },
];

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

test("long pauses are capped and the screen builds up frame by frame", () => {
  const played = timeline(FRAMES);
  expect(played.map((f) => f.t)).toEqual([0, 5, 2005, 2015, 2025]);
  expect(screenAt(played, 4)).toEqual([{ typed: false, text: "Welcome\n" }]);
  expect(screenAt(played, 2010)).toEqual([
    { typed: false, text: "Welcome\nroot@web01:~# " }, { typed: true, text: "uname -a\n" },
  ]);
});

test("the player starts on the whole session, replays it, and never renders markup", () => {
  const { container } = render(<SessionReplay finding={7} frames={FRAMES} />);
  const term = screen.getByLabelText("What the intruder saw and typed");
  expect(term.textContent).toContain("Linux web01");
  expect(container.querySelector("img")).toBeNull();
  expect(term.textContent).toContain("<img src=x onerror=alert(1)>");
  expect(screen.getByRole("link", { name: "Download .cast" }).getAttribute("href")).toBe("/api/v1/findings/7/session.cast");
  fireEvent.click(screen.getByRole("button", { name: "Replay from the start" }));
  act(() => { vi.advanceTimersByTime(100); });
  expect(term.textContent).toBe("Welcome\nroot@web01:~# ");
  fireEvent.click(screen.getByRole("button", { name: "Pause" }));
  fireEvent.change(screen.getByRole("combobox"), { target: { value: "8" } });
  fireEvent.click(screen.getByRole("button", { name: "Play" }));
  act(() => { vi.advanceTimersByTime(400); });
  expect(screen.getByText("uname -a", { exact: false }).className).toBe("typed");
  expect(screen.getByRole("button", { name: "Replay from the start" })).toBeTruthy();
});

test("a session without frames shows no player", () => {
  const { container } = render(<SessionReplay finding={1} frames={[]} />);
  expect(container.innerHTML).toBe("");
});
