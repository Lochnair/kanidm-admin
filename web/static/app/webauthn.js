function decodeBase64URL(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0)).buffer;
}

function encodeBase64URL(value) {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function creationOptions(challenge) {
  const options = challenge.publicKey || challenge;
  options.challenge = decodeBase64URL(options.challenge);
  options.user.id = decodeBase64URL(options.user.id);
  for (const descriptor of options.excludeCredentials || []) descriptor.id = decodeBase64URL(descriptor.id);
  return options;
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-webauthn-create]");
  if (!button) return;
  const label = document.getElementById("passkey-label")?.value.trim();
  if (!label) {
    window.alert("Enter a passkey label.");
    return;
  }
  if (!window.isSecureContext || !navigator.credentials?.create) {
    window.alert("WebAuthn is unavailable in this browser context.");
    return;
  }
  button.disabled = true;
  try {
    const challenge = JSON.parse(button.dataset.challenge);
    const credential = await navigator.credentials.create({ publicKey: creationOptions(challenge) });
    const response = {
      id: credential.id,
      rawId: encodeBase64URL(credential.rawId),
      response: {
        attestationObject: encodeBase64URL(credential.response.attestationObject),
        clientDataJSON: encodeBase64URL(credential.response.clientDataJSON),
        transports: credential.response.getTransports ? credential.response.getTransports() : []
      },
      type: credential.type,
      extensions: credential.getClientExtensionResults()
    };
    const form = document.createElement("form");
    form.method = "post";
    form.action = `/credential-updates/${encodeURIComponent(button.dataset.flow)}/passkeys/finish`;
    for (const [name, value] of Object.entries({ csrf: button.dataset.csrf, label, credential: JSON.stringify(response) })) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = name;
      input.value = value;
      form.appendChild(input);
    }
    document.body.appendChild(form);
    form.submit();
  } catch (_) {
    window.alert("Passkey registration was cancelled or rejected.");
    button.disabled = false;
  }
});
