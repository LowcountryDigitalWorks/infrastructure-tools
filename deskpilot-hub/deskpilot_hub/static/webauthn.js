(function () {
  function b64urlToBuf(value) {
    var padded = value.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4) padded += "=";
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function selectedMode() {
    var checked = document.querySelector('input[name="session_mode"]:checked');
    return checked ? checked.value : "30d";
  }

  function setStatus(text) {
    document.querySelectorAll("[data-passkey-status]").forEach(function (node) {
      node.textContent = text;
    });
  }

  async function postJson(path, payload) {
    var response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(payload || {}),
    });
    var body = await response.json();
    if (!response.ok) {
      throw new Error(body.error || "WEBAUTHN_FAILED");
    }
    return body;
  }

  function decodeOptions(options) {
    options.challenge = b64urlToBuf(options.challenge);
    if (options.user && options.user.id) options.user.id = b64urlToBuf(options.user.id);
    ["allowCredentials", "excludeCredentials"].forEach(function (key) {
      if (!options[key]) return;
      options[key] = options[key].map(function (item) {
        return { type: item.type, id: b64urlToBuf(item.id) };
      });
    });
    return options;
  }

  async function login() {
    setStatus("Waiting for passkey…");
    var options = decodeOptions(await postJson("/webauthn/login/options", {}));
    var assertion = await navigator.credentials.get({ publicKey: options });
    await postJson("/webauthn/login/verify", {
      id: assertion.id,
      session_mode: selectedMode(),
      response: {
        clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
        authenticatorData: bufToB64url(assertion.response.authenticatorData),
        signature: bufToB64url(assertion.response.signature),
        userHandle: assertion.response.userHandle ? bufToB64url(assertion.response.userHandle) : null,
      },
    });
    var nextField = document.querySelector('input[name="next"]');
    var nextPath = safeConsoleNext(nextField && nextField.value ? nextField.value : "");
    if (nextPath) {
      window.location.assign(nextPath);
      return;
    }
    window.location.reload();
  }

  function safeConsoleNext(raw) {
    if (raw === "/console" || raw === "/console/") {
      return "/console/fleet";
    }
    if (typeof raw !== "string" || !/^\/console(?:\/[A-Za-z0-9._~-]+)+$/.test(raw)) {
      return "";
    }
    var parts = raw.split("/");
    var safe = "/console";
    for (var i = 2; i < parts.length; i += 1) {
      if (!/^[A-Za-z0-9._~-]+$/.test(parts[i])) {
        return "";
      }
      safe += "/" + parts[i];
    }
    return safe;
  }

  async function register() {
    setStatus("Waiting for passkey…");
    var labelNode = document.getElementById("passkey-label");
    var options = decodeOptions(await postJson("/webauthn/register/options", {}));
    var cred = await navigator.credentials.create({ publicKey: options });
    await postJson("/webauthn/register/verify", {
      id: cred.id,
      label: labelNode ? labelNode.value : "Passkey",
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        attestationObject: bufToB64url(cred.response.attestationObject),
      },
    });
    window.location.reload();
  }

  document.querySelectorAll("[data-passkey-login]").forEach(function (button) {
    button.addEventListener("click", function () {
      login().catch(function (err) { setStatus(err.message || "Passkey sign-in failed"); });
    });
  });
  document.querySelectorAll("[data-passkey-register]").forEach(function (button) {
    button.addEventListener("click", function () {
      register().catch(function (err) { setStatus(err.message || "Passkey registration failed"); });
    });
  });
})();
