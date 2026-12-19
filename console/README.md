# console

The deceptionfield web console (React 18, Vite, TypeScript). The Django manager serves the built app at `/app/`.

- `npm install` then `npm run build` writes to `../deceptionfield/static/console` (git-ignored). Reload `/app/` afterwards.
- `npm run dev` starts Vite with a proxy to a manager on `127.0.0.1:19720` (`/api`, `/login`, `/logout`). Run the manager with `--port 19720`.
- Assets are served by the manager's static handling; see the note below on restarts.
- `npm run typecheck` and `npm test` (vitest, jsdom).
- Brand tokens and fonts come from `../deceptionfield/static/rf/` through the `@rf` alias; they are not copied into this directory.

After a rebuild, restart the manager. `index.html` is read on each request, but WhiteNoise indexes the built assets once at start (autorefresh is off and `DEBUG` is false), so the new hashed files would 404 until restart.

## End-to-end journey

`npm run build` then `npm run e2e` runs one Playwright journey (setup wizard, onboarding, trip test, sign out and in) against a real manager. `e2e/support/manager.py` creates a throwaway Postgres database (`DF_TEST_PG_HOST/PORT/USER/PASSWORD`, as for pytest), starts the manager on a free port and removes both when Playwright finishes or dies. Install the browser once with `npx playwright install chromium`. The trip observation is posted to `/wire/` with the generated sensor key; there is no test-only endpoint.
