/*
 * deceptionfield-web: adds a web app trap's honey field to every form on the page. People never see the field
 * and screen readers skip it; a bot that fills in every input fills it in, and the server middleware
 * (deceptionfield_web or @deceptionfield/web) reports the form.
 *
 *   <script src="/static/deceptionfield-web.js" data-field="website" defer></script>
 *
 * data-field is the trap's DF_WEB_TRAP_FIELD. Forms added later are armed when they are submitted.
 */
(function () {
  "use strict";
  var script = document.currentScript;
  var name = script && script.getAttribute("data-field");
  if (!name || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(name)) return;

  function arm(form) {
    if (!form || !form.elements || form.elements.namedItem(name)) return;
    var wrap = document.createElement("div");
    wrap.setAttribute("aria-hidden", "true");
    wrap.style.cssText = "position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden";
    var input = document.createElement("input");
    input.type = "text";
    input.name = name;
    input.tabIndex = -1;
    input.autocomplete = "off";
    wrap.appendChild(input);
    form.appendChild(wrap);
  }

  function armAll() {
    Array.prototype.forEach.call(document.forms, arm);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", armAll);
  else armAll();
  document.addEventListener("submit", function (event) { arm(event.target); }, true);
})();
