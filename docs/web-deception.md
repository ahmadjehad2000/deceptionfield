# Web app deception

A web app trap puts decoys inside your own web application, where a network decoy cannot reach: paths that only an intruder or a scanner asks for, a cookie no browser changes by itself, and a form field no person sees. The application reports each to Deceptionfield through a small middleware, and each report is an incident like any decoy's.

## The three signals

| Signal | What the middleware does | Rule |
|---|---|---|
| **Decoy route**: a request for `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin/`, `/backup.zip` or `/api/internal/debug` | Answers `404 Not Found` without calling your application, and reports the request | `web-decoy-route-hit` (medium, T1595.003) |
| **Honey cookie**: a cookie such as `is_admin=false`, set on HTML responses to browsers that do not hold it | Reports a request that brings it back with another value (`is_admin=true`), and passes the request on; your application never reads the cookie | `web-honey-cookie-tampered` (high, T1190) |
| **Honey field**: a text input such as `website`, hidden from people and screen readers | Reports a form sent with it filled in, and passes the form on | `web-honey-field-filled` (low, T1595) |

The cookie's name and value and the field's name are chosen for each trap from a short list, so two applications' traps differ.

A changed honey cookie is the strongest of the three. No browser edits a cookie: someone is changing requests by hand, or with a proxy such as Burp, to see what the application trusts. That is the step before an exploit. Decoy routes are requested all day by scanners on the internet, so for a public application they are a measure of noise. For an internal application, or after a sign-in, they are someone with a foothold.

## Setting it up

1. Create a canary token of kind **Web app trap** (Canaries, under Web apps) for the site the application belongs to. Nothing has to be created first.
2. Open **What to plant** on its row. It shows the settings, ready to paste into the application's environment:

   ```
   DF_WEB_TRAP_URL=https://deceptionfield.example.com/w/<ident>/event
   DF_WEB_TRAP_KEY=<the trap's key>
   DF_WEB_TRAP_ROUTES=/.env,/.git/config,/wp-login.php,/phpmyadmin/,/backup.zip,/api/internal/debug
   DF_WEB_TRAP_COOKIE=is_admin=false
   DF_WEB_TRAP_FIELD=website
   ```

   The key signs the application's reports, and only for this trap. Keep it with the application's other secrets.
3. Add the middleware.
   - **Python**: `pip install deceptionfield-web-python-<version>.tar.gz` (attached to each release, standard library only, Python 3.9 or later), then:
     - WSGI (Flask: `app.wsgi_app = WSGIMiddleware(app.wsgi_app)`) or ASGI (Starlette, FastAPI: `app = ASGIMiddleware(app)`), both from `deceptionfield_web`.
     - Django: `"deceptionfield_web.DjangoMiddleware"` first in `MIDDLEWARE`. The settings may also be a `DF_WEB_TRAP` dict in `settings.py` with the same names.
   - **Node**: `npm install ./deceptionfield-web-node-<version>.tgz` (no dependencies, Node 18 or later), then `app.use(require("@deceptionfield/web").trap())`. Put it after `express.urlencoded()`, so it can see forms.
4. Add the honey field to your forms. Either:
   - render it server side: `trap.field_html()` in Python, `fieldHtml(name)` in Node;
   - or load `deceptionfield-web-<version>.js` with `data-field` set to the field's name: `<script src="/static/deceptionfield-web.js" data-field="website" defer></script>`. It arms every form on the page, and forms added later when they are submitted.

The Deceptionfield manager must be reachable from the application at the trap's URL. The middleware sends nothing until something happens.

## What a report holds

The method, the path without its query, the user agent and the client's address, and of a changed cookie the value it came back with (80 characters at most). Never a body, a field's content, another cookie or a header. Behind a reverse proxy, construct the middleware with `trust_forwarded=True` (Python) or `trustForwarded: true` (Node) to take the client's address from `X-Forwarded-For`. Only do so when the proxy sets that header itself, since a client can send its own.

Each report carries an event id and is signed with HMAC-SHA256 over `<timestamp>.<body>`, as Deceptionfield's webhooks are (`X-DF-Timestamp`, `X-DF-Signature: v1=…`). The manager refuses a report that is unsigned, signed with another key or more than five minutes old: it answers it as an unknown URL, so the route tells nobody whether a trap exists. A report sent twice counts once.

Reports are sent from a background thread (Python) or without waiting (Node). They are folded to one per client address, signal and path a minute, and dropped if they cannot be sent. A report never slows or fails a request.

## Limits

- The middleware sees only what reaches it. A decoy route that a CDN or a web server answers first never gets to it.
- The Python WSGI and ASGI middleware read URL-encoded forms of up to 64 KB for the honey field; the Django middleware also reads multipart forms, which Django parses itself. The Node middleware reads `req.body`, so it needs a body parser before it.
- The packages are release attachments, not published to PyPI or npm.
