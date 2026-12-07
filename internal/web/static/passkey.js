// Latchkey passkey support: the only script on the sign-in pages.
(function () {
  "use strict";
  var b64 = {
    dec: function (s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
      var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a.buffer; },
    enc: function (buf) { var a = new Uint8Array(buf), s = ""; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
      return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
  };
  function csrf() { var m = document.querySelector('meta[name="csrf"]'); return m ? m.content : ""; }
  function post(url, body) {
    return fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || "Request failed"); return j; }); });
  }
  function show(msg) { var e = document.getElementById("pk-error"); if (e) { e.textContent = msg; e.hidden = false; } }
  function supported() { return window.PublicKeyCredential && navigator.credentials; }

  function signIn(btn) {
    var q = btn.dataset;
    post("/login/passkey/options", { rd: q.rd || "", stepup: q.stepup === "1" }).then(function (o) {
      var pk = o.publicKey; pk.challenge = b64.dec(pk.challenge);
      (pk.allowCredentials || []).forEach(function (c) { c.id = b64.dec(c.id); });
      return navigator.credentials.get({ publicKey: pk });
    }).then(function (c) {
      return post("/login/passkey/verify", { id: c.id, rawId: b64.enc(c.rawId), type: c.type, response: {
        clientDataJSON: b64.enc(c.response.clientDataJSON), authenticatorData: b64.enc(c.response.authenticatorData),
        signature: b64.enc(c.response.signature), userHandle: c.response.userHandle ? b64.enc(c.response.userHandle) : "" } });
    }).then(function (r) { window.location.assign(r.redirect); })
      .catch(function (e) { show(e.name === "NotAllowedError" ? "Passkey sign-in was cancelled." : e.message); });
  }

  function register(btn) {
    var label = (document.getElementById("pk-label") || {}).value || "";
    post("/account/passkeys/options", {}).then(function (o) {
      var pk = o.publicKey; pk.challenge = b64.dec(pk.challenge); pk.user.id = b64.dec(pk.user.id);
      (pk.excludeCredentials || []).forEach(function (c) { c.id = b64.dec(c.id); });
      return navigator.credentials.create({ publicKey: pk });
    }).then(function (c) {
      return post("/account/passkeys/verify?label=" + encodeURIComponent(label), { id: c.id, rawId: b64.enc(c.rawId), type: c.type,
        response: { clientDataJSON: b64.enc(c.response.clientDataJSON), attestationObject: b64.enc(c.response.attestationObject),
          transports: c.response.getTransports ? c.response.getTransports() : [] } });
    }).then(function (r) { window.location.assign(r.redirect); })
      .catch(function (e) { show(e.name === "InvalidStateError" ? "This device already has a passkey for your account." :
        e.name === "NotAllowedError" ? "Adding the passkey was cancelled." : e.message); });
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-autosubmit]").forEach(function (el) {
      el.addEventListener("change", function () { if (el.files && el.files.length) el.form.submit(); });
    });
    document.querySelectorAll("[data-passkey-only]").forEach(function (el) { el.hidden = !supported(); });
    document.querySelectorAll("[data-passkey]").forEach(function (btn) {
      if (!supported()) { btn.hidden = true; return; }
      btn.hidden = false;
      btn.addEventListener("click", function () { btn.dataset.passkey === "register" ? register(btn) : signIn(btn); });
    });
  });
})();
