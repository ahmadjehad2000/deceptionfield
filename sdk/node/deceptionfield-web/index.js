"use strict";
/*
 * @deceptionfield/web: a web app trap's decoy routes, honey cookie and honey form field as Connect/Express
 * middleware, reporting to Deceptionfield. The same behaviour as the Python package (sdk/python):
 *
 * - a request for a decoy route is answered 404 Not Found without reaching the application, and reported;
 * - the honey cookie is set for a browser that does not hold it, and a request that brings it back changed is
 *   reported and passed on;
 * - a form whose honey field is filled in is reported and passed on (read from req.body, so put this after
 *   express.urlencoded()).
 *
 * A report is signed with the trap's key (HMAC-SHA256, as Deceptionfield verifies it) and sent in the
 * background; reports fold to one per address, kind and path a minute. It holds the method, path (no query),
 * user agent, client address and a changed cookie's value: never a body, another cookie or a header.
 * No dependencies.
 */
const crypto = require("node:crypto");
const http = require("node:http");
const https = require("node:https");

const FOLD_MS = 60000;
const NOT_FOUND = "Not Found\n";

function fromEnv(env = process.env) {
  if (!env.DF_WEB_TRAP_URL || !env.DF_WEB_TRAP_KEY) return null;
  return {
    url: env.DF_WEB_TRAP_URL,
    key: env.DF_WEB_TRAP_KEY,
    routes: (env.DF_WEB_TRAP_ROUTES || "").split(",").map((r) => r.trim()).filter(Boolean),
    cookie: env.DF_WEB_TRAP_COOKIE || "",
    field: env.DF_WEB_TRAP_FIELD || "",
  };
}

function cookieValue(header, name) {
  for (const part of String(header || "").split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && part.slice(0, at).trim() === name) {
      const raw = part.slice(at + 1).trim().replace(/^"(.*)"$/, "$1");
      try { return decodeURIComponent(raw); } catch { return raw; }
    }
  }
  return null;
}

function post(url, headers, body) {
  const target = new URL(url);
  const request = (target.protocol === "https:" ? https : http).request(target, {
    method: "POST", headers: { ...headers, "Content-Length": Buffer.byteLength(body) }, timeout: 5000,
  });
  request.on("timeout", () => request.destroy());
  request.on("error", () => {});
  request.on("response", (response) => response.resume());
  request.end(body);
}

/** The middleware, or a pass-through when there are no settings (options or DF_WEB_TRAP_* variables). */
function trap(options) {
  const settings = options && options.url ? options : fromEnv();
  if (!settings) return (req, res, next) => next();
  const routes = (settings.routes || []).filter((r) => r.startsWith("/"));
  const [cookieName, cookieWanted] = settings.cookie && settings.cookie.includes("=")
    ? [settings.cookie.slice(0, settings.cookie.indexOf("=")), settings.cookie.slice(settings.cookie.indexOf("=") + 1)] : [null, null];
  const field = settings.field || null;
  const send = settings.send || post;
  const folded = new Map();

  const report = (signal, req, path, source, value = "") => {
    const now = Date.now();
    const key = `${source}|${signal}|${path}`;
    if (now - (folded.get(key) ?? -FOLD_MS) < FOLD_MS) return false;
    if (folded.size > 4096) folded.clear();
    folded.set(key, now);
    const body = JSON.stringify({
      event_id: crypto.randomUUID(), time: new Date(now).toISOString(), signal, source,
      method: String(req.method || "").slice(0, 16), path: path.slice(0, 256),
      user_agent: String(req.headers["user-agent"] || "").slice(0, 256), value: String(value).slice(0, 80),
    });
    const stamp = String(Math.floor(now / 1000));
    const signature = "v1=" + crypto.createHmac("sha256", settings.key).update(`${stamp}.`).update(body).digest("hex");
    try {
      send(settings.url, { "Content-Type": "application/json", "X-DF-Timestamp": stamp, "X-DF-Signature": signature }, body);
    } catch {
      // A report never fails the request.
    }
    return true;
  };

  return function deceptionfieldWeb(req, res, next) {
    const path = String(req.originalUrl || req.url || "/").split("?")[0];
    const forwarded = settings.trustForwarded ? String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() : "";
    const source = forwarded || (req.socket && req.socket.remoteAddress) || "";
    if (routes.some((r) => path === r || (r.endsWith("/") && path.startsWith(r)))) {
      report("route", req, path, source);
      res.statusCode = 404;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.setHeader("Content-Length", Buffer.byteLength(NOT_FOUND));
      res.end(NOT_FOUND);
      return;
    }
    if (cookieName) {
      const value = cookieValue(req.headers.cookie, cookieName);
      if (value !== null && value !== cookieWanted) report("cookie", req, path, source, value);
      if (value === null && /text\/html/.test(String(req.headers.accept || ""))) {
        res.setHeader("Set-Cookie", [...[].concat(res.getHeader("Set-Cookie") || []), `${cookieName}=${cookieWanted}; Path=/; SameSite=Lax`]);
      }
    }
    if (field && req.method === "POST" && req.body && typeof req.body === "object") {
      const filled = req.body[field];
      if (filled !== undefined && String(filled).trim()) report("field", req, path, source);
    }
    next();
  };
}

/** The honey field for a server-rendered form. */
function fieldHtml(name) {
  if (!name || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(name)) return "";
  return `<div aria-hidden="true" style="position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden"><input type="text" name="${name}" tabindex="-1" autocomplete="off"></div>`;
}

module.exports = { trap, fromEnv, fieldHtml };
