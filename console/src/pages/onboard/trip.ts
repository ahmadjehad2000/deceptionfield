/** The start of the trip-test window, kept in sessionStorage (a timestamp, nothing secret). */
const key = (slug: string) => `df.trip.since.${slug}`;

export function startTrip(slug: string, at: string = new Date().toISOString()): string {
  try {
    sessionStorage.setItem(key(slug), at);
  } catch {
    // Not kept; a refresh will start the window again.
  }
  return at;
}

export function clearTrip(slug: string) {
  try {
    sessionStorage.removeItem(key(slug));
  } catch {
    // Nothing to clear.
  }
}

/** The recorded start, or now (recorded) when no kit was generated in this session. */
export function sinceFor(slug: string): string {
  try {
    const kept = sessionStorage.getItem(key(slug));
    if (kept) return kept;
  } catch {
    // Storage unavailable: use the time of this visit.
  }
  return startTrip(slug);
}
