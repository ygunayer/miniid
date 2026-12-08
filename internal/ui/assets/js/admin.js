// Realm admin pages. Without this script the forms still work; they just
// show every field.
"use strict";

// The new-client form: show the fields of the chosen protocol, and fill in
// the client ID from the name until it is typed in by hand.
function clientForm(form) {
  const protocol = form.querySelector("[name=protocol]");
  const name = form.querySelector("[name=name]");
  const clientID = form.querySelector("[name=client_id]");
  const redirects = form.querySelector("[name=redirect_uris]");
  if (!protocol) return;

  // Fields of the other protocol are hidden and disabled, so they are not
  // submitted either.
  const apply = () => {
    const p = protocol.value;
    for (const el of form.querySelectorAll("[data-protocol]")) {
      const on = el.dataset.protocol === p;
      el.hidden = !on;
      if (el.matches("fieldset")) el.disabled = !on;
      for (const input of el.querySelectorAll("input, textarea, select")) input.disabled = !on;
    }
    // OIDC needs a redirect URI; SAML may take its ACS URLs from metadata.
    if (redirects) redirects.required = p === "oidc";
    if (clientID) {
      clientID.placeholder = p === "oidc" ? "made from the display name" : "https://sp.example.com/saml/metadata";
      clientID.required = p === "saml";
    }
  };
  // The client ID follows the name until it is typed in by hand, and only
  // for OIDC: a SAML entity ID is the service provider's, usually a URL.
  let edited = clientID ? clientID.value !== "" : true;
  const fill = () => {
    if (!edited && clientID && name) clientID.value = protocol.value === "oidc" ? slug(name.value) : "";
  };
  if (clientID) clientID.addEventListener("input", () => { edited = clientID.value !== ""; });
  if (name) name.addEventListener("input", fill);
  // Generate: back to the ID made from the display name, which the field
  // follows again; pressed again, a fresh ID with a random suffix each time.
  const generate = form.querySelector("[data-generate-client-id]");
  let generated = "";
  if (generate && clientID) generate.addEventListener("click", () => {
    const base = slug(name ? name.value : "");
    if (base && clientID.value !== base && clientID.value !== generated) {
      clientID.value = base;
      edited = false;
    } else {
      clientID.value = generated = (base || "client").slice(0, 57) + "-" + random(6);
      edited = true;
    }
    clientID.focus();
  });
  protocol.addEventListener("change", () => { apply(); fill(); });
  apply();
}

// random returns n lowercase letters and digits.
function random(n) {
  const abc = "abcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => abc[b % abc.length]).join("");
}

// slug matches the server's: lowercase letters and digits, dashes between.
function slug(s) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64).replace(/-+$/, "");
}

for (const form of document.querySelectorAll("form[data-client-form]")) clientForm(form);
