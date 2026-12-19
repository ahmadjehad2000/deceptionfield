import type { Branding } from "./api/types";

const HEX = /^#[0-9a-fA-F]{6}$/;
export const DEFAULT_NAME = "deceptionfield";
const PNG = "data:image/png;base64,";

/** Applies colour overrides (only strict #rrggbb) and the title. The display name is returned as plain text for React to escape. */
export function applyBranding(branding: Branding, root: HTMLElement = document.documentElement) {
  const set = (names: string[], value: string | null) => {
    if (value && HEX.test(value)) for (const name of names) root.style.setProperty(name, value);
  };
  set(["--rf-brand-primary"], branding.primary);
  set(["--rf-accent"], branding.accent);
  const displayName = branding.display_name?.trim() || DEFAULT_NAME;
  document.title = displayName;
  const logo = branding.logo && branding.logo.startsWith(PNG) ? branding.logo : null;
  return { displayName, logo };
}
