"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const { trap, fromEnv, fieldHtml } = require("..");

const KEY = "k".repeat(43);
const ENV = {
  DF_WEB_TRAP_URL: "https://df.example/w/abc/event", DF_WEB_TRAP_KEY: KEY,
  DF_WEB_TRAP_ROUTES: "/.env,/phpmyadmin/", DF_WEB_TRAP_COOKIE: "is_admin=false", DF_WEB_TRAP_FIELD: "website",
};

async function serve(middleware) {
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => { raw += chunk; });
    req.on("end", () => {
      if (req.headers["content-type"] === "application/x-www-form-urlencoded") req.body = Object.fromEntries(new URLSearchParams(raw));
      middleware(req, res, () => { res.setHeader("Content-Type", "text/html"); res.end("<p>app</p>"); });
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

test("decoy routes, a changed cookie and a filled field are reported, signed; the rest is untouched", async () => {
  const sent = [];
  const settings = { ...fromEnv(ENV), send: (url, headers, body) => sent.push({ url, headers, body }) };
  const { server, base } = await serve(trap(settings));
  try {
    const env = await fetch(`${base}/.env?x=1`, { headers: { "User-Agent": "sqlmap/1.8" } });
    assert.equal(env.status, 404);
    assert.equal(await env.text(), "Not Found\n");
    assert.equal((await fetch(`${base}/phpmyadmin/index.php`)).status, 404);
    const page = await fetch(`${base}/`, { headers: { Accept: "text/html" } });
    assert.equal(await page.text(), "<p>app</p>");
    assert.match(page.headers.get("set-cookie"), /^is_admin=false; Path=\/; SameSite=Lax$/);
    const held = await fetch(`${base}/`, { headers: { Accept: "text/html", Cookie: "is_admin=false" } });
    assert.equal(held.headers.get("set-cookie"), null);
    assert.equal(sent.length, 2);
    await fetch(`${base}/account`, { headers: { Cookie: "a=1; is_admin=true" } });
    await fetch(`${base}/contact`, { method: "POST", body: "name=x&website=http%3A%2F%2Fspam", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
    await fetch(`${base}/contact`, { method: "POST", body: "name=x&website=", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
    await fetch(`${base}/.env`); // folded into the first
  } finally {
    server.close();
  }
  const events = sent.map((s) => JSON.parse(s.body));
  assert.deepEqual(events.map((e) => [e.signal, e.path, e.value]), [
    ["route", "/.env", ""], ["route", "/phpmyadmin/index.php", ""], ["cookie", "/account", "true"], ["field", "/contact", ""]]);
  assert.equal(events[0].user_agent, "sqlmap/1.8");
  assert.equal(events[0].source, "127.0.0.1");
  for (const { url, headers, body } of sent) {
    assert.equal(url, ENV.DF_WEB_TRAP_URL);
    const want = "v1=" + crypto.createHmac("sha256", KEY).update(`${headers["X-DF-Timestamp"]}.${body}`).digest("hex");
    assert.equal(headers["X-DF-Signature"], want);
  }
});

test("without settings it passes everything on; the field markup is inert", async () => {
  let called = 0;
  trap(undefined)({}, {}, () => { called += 1; });
  assert.equal(fromEnv({}), null);
  assert.equal(called, process.env.DF_WEB_TRAP_URL ? 0 : 1);
  assert.match(fieldHtml("website"), /name="website" tabindex="-1"/);
  assert.equal(fieldHtml('x" onfocus="alert(1)'), "");
});
