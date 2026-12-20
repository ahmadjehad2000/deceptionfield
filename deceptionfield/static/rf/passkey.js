// Passkeys on the sign-in pages (signin.py): register one as the first factor, or sign in with one.
// Shown only where the browser can use them (a secure context: HTTPS, or localhost).
(function () {
  "use strict";
  var script = document.currentScript;
  var next = (script && script.getAttribute("data-next")) || "/";
  if (!window.PublicKeyCredential || !window.isSecureContext) return;
  document.querySelectorAll("[data-passkey]").forEach(function (el) { el.hidden = false; });

  function toBytes(value) {
    var text = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4));
    var out = new Uint8Array(text.length);
    for (var i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
    return out.buffer;
  }
  function toText(buffer) {
    var bytes = new Uint8Array(buffer), text = "";
    for (var i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function csrf() {
    var match = document.cookie.split("; ").find(function (c) { return c.indexOf("csrftoken=") === 0; });
    return match ? decodeURIComponent(match.slice(10)) : "";
  }
  function post(body) {
    return fetch("/login/passkey/?next=" + encodeURIComponent(next), {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrf(), Accept: "application/json" },
      body: JSON.stringify(body)
    }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) throw new Error(data.detail || "The passkey could not be used.");
        return data;
      });
    });
  }
  function creation(o) {
    o.challenge = toBytes(o.challenge);
    o.user.id = toBytes(o.user.id);
    (o.excludeCredentials || []).forEach(function (c) { c.id = toBytes(c.id); });
    return { publicKey: o };
  }
  function request(o) {
    o.challenge = toBytes(o.challenge);
    (o.allowCredentials || []).forEach(function (c) { c.id = toBytes(c.id); });
    return { publicKey: o };
  }
  function serialize(credential) {
    var r = credential.response, response = { clientDataJSON: toText(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = toText(r.attestationObject);
      if (r.getTransports) response.transports = r.getTransports();
    } else {
      response.authenticatorData = toText(r.authenticatorData);
      response.signature = toText(r.signature);
      if (r.userHandle) response.userHandle = toText(r.userHandle);
    }
    return { id: credential.id, rawId: toText(credential.rawId), type: credential.type, response: response,
             clientExtensionResults: credential.getClientExtensionResults() };
  }
  function showError(message) {
    var el = document.querySelector("[data-passkey-error]");
    if (el) { el.textContent = message; el.hidden = false; el.focus && el.setAttribute("tabindex", "-1"); el.focus(); }
  }
  function showCodes(codes) {
    var list = document.querySelector("[data-passkey-codes]");
    codes.forEach(function (code) {
      var li = document.createElement("li"), c = document.createElement("code");
      c.textContent = code; li.appendChild(c); list.appendChild(li);
    });
    document.querySelectorAll("form, [data-passkey]").forEach(function (el) { el.hidden = true; });
    document.querySelector("h1").textContent = "Recovery codes";
    var intro = document.createElement("p");
    intro.textContent = "Your passkey is set. Keep these ten codes somewhere safe: each one signs you in once if you lose it. They are shown only now.";
    list.parentNode.insertBefore(intro, list);
    list.hidden = false;
    document.querySelector("[data-passkey-continue]").hidden = false;
  }

  document.querySelectorAll("[data-passkey-start]").forEach(function (button) {
    button.addEventListener("click", function () {
      var purpose = button.getAttribute("data-purpose");
      var nameField = document.getElementById("passkey-name");
      button.disabled = true;
      post({ step: "options", purpose: purpose }).then(function (data) {
        return purpose === "register"
          ? navigator.credentials.create(creation(data.options))
          : navigator.credentials.get(request(data.options));
      }).then(function (credential) {
        return post({ step: "finish", purpose: purpose, credential: serialize(credential),
                      name: nameField ? nameField.value : "" });
      }).then(function (data) {
        if (data.codes) showCodes(data.codes);
        else window.location.assign(data.next || next);
      }).catch(function (error) {
        showError(error && error.name === "NotAllowedError"
          ? "The passkey request was cancelled or timed out. Try again, or use a code."
          : (error && error.message) || "The passkey could not be used.");
      }).finally(function () { button.disabled = false; });
    });
  });
})();
