import { useEffect } from "react";
import { useLocation } from "react-router-dom";

const SETTLE_MS = 3000;

/**
 * Brings the element the address names (#reports, #finding-42) into view once the page is `ready`. The sections
 * of a page load one by one and push each other down, so for a few seconds the element is followed as the page
 * grows; that stops the moment the reader scrolls, types or clicks.
 */
export function useHashScroll(ready: boolean) {
  const { hash } = useLocation();
  useEffect(() => {
    if (!ready || hash.length < 2) return;
    const show = () => document.getElementById(decodeURIComponent(hash.slice(1)))?.scrollIntoView?.();
    show();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(show);
    observer.observe(document.body);
    const stop = () => observer.disconnect();
    const timer = setTimeout(stop, SETTLE_MS);
    const events = ["wheel", "keydown", "pointerdown"] as const;
    for (const name of events) window.addEventListener(name, stop, { passive: true });
    return () => {
      stop();
      clearTimeout(timer);
      for (const name of events) window.removeEventListener(name, stop);
    };
  }, [ready, hash]);
}
