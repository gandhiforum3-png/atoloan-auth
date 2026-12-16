// Passkey steps of dealer and staff sign-in and the staff invite (atoloans-auth).
// The server renders the WebAuthn options as JSON (binary fields base64url) in
// data-options; this asks the browser for the passkey, then posts the answer back as
// JSON in the hidden "credential" field. A static file, so the page's CSP allows no
// inline script.
(function () {
  "use strict";
  var form = document.getElementById("passkey-form");
  if (!form) return;
  var button = document.getElementById("passkey-button");
  var errorBox = document.getElementById("passkey-error");
  var unsupported = document.getElementById("passkey-unsupported");
  var mode = form.getAttribute("data-mode");
  var options = JSON.parse(form.getAttribute("data-options"));

  function fromB64url(value) {
    var b64 = value.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    var raw = atob(b64);
    var bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  }

  function toB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var raw = "";
    for (var i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function publicKey() {
    var o = JSON.parse(JSON.stringify(options));
    o.challenge = fromB64url(o.challenge);
    if (mode === "register") {
      o.user.id = fromB64url(o.user.id);
      (o.excludeCredentials || []).forEach(function (c) { c.id = fromB64url(c.id); });
    } else {
      (o.allowCredentials || []).forEach(function (c) { c.id = fromB64url(c.id); });
    }
    return o;
  }

  function serialize(credential) {
    var r = credential.response;
    var out = {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      response: { clientDataJSON: toB64url(r.clientDataJSON) }
    };
    if (credential.authenticatorAttachment) out.authenticatorAttachment = credential.authenticatorAttachment;
    if (mode === "register") {
      out.response.attestationObject = toB64url(r.attestationObject);
      if (typeof r.getTransports === "function") out.response.transports = r.getTransports();
    } else {
      out.response.authenticatorData = toB64url(r.authenticatorData);
      out.response.signature = toB64url(r.signature);
      if (r.userHandle) out.response.userHandle = toB64url(r.userHandle);
    }
    return JSON.stringify(out);
  }

  if (!window.PublicKeyCredential || !navigator.credentials) {
    unsupported.hidden = false;
    button.disabled = true;
    return;
  }

  button.addEventListener("click", function () {
    // The staff invite's password fields: the browser's own checks first
    if (form.reportValidity && !form.reportValidity()) return;
    errorBox.hidden = true;
    button.disabled = true;
    var request = mode === "register"
      ? navigator.credentials.create({ publicKey: publicKey() })
      : navigator.credentials.get({ publicKey: publicKey() });
    request.then(function (credential) {
      if (!credential) throw new Error("no credential");
      document.getElementById("credential").value = serialize(credential);
      form.submit();
    }).catch(function () {
      // Cancelled, timed out, or no matching passkey: the same challenge can be tried again
      errorBox.hidden = false;
      button.disabled = false;
      button.focus();
    });
  });
})();
