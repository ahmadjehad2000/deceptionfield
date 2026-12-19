import type { Branding } from "./api/types";
import { setProduct } from "./title";

const HEX = /^#[0-9a-fA-F]{6}$/;
export const DEFAULT_NAME = "deceptionfield";
const PNG = "data:image/png;base64,";

/** WCAG relative luminance of a #rrggbb colour. */
export function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** Applies colour overrides (only strict #rrggbb) and the title. The display name is returned as plain text for React to escape. */
export function applyBranding(branding: Branding, root: HTMLElement = document.documentElement) {
  const set = (names: string[], value: string | null) => {
    if (value && HEX.test(value)) for (const name of names) root.style.setProperty(name, value);
  };
  set(["--df-brand-primary"], branding.primary);
  set(["--df-accent"], branding.accent);
  const displayName = branding.display_name?.trim() || DEFAULT_NAME;
  // Text on the accent (a primary button) is the darker or the lighter ink, whichever the accent leaves readable.
  if (branding.accent && HEX.test(branding.accent)) root.style.setProperty("--df-on-accent", luminance(branding.accent) > 0.25 ? "#15141A" : "#F3F2F0");
  setProduct(displayName);
  const logo = branding.logo && branding.logo.startsWith(PNG) ? branding.logo : null;
  return { displayName, logo };
}
