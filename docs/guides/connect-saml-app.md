# Connecting an app with SAML

Use SAML for apps that offer SAML 2.0 single sign-on and no OpenID Connect; if an app offers both, [OpenID Connect](connect-oidc-app.md) is usually simpler. In SAML terms, miniid is the **identity provider (IdP)** and the app is the **service provider (SP)**.

The examples use the realm `homelab`, miniid at `https://id.example.com`, and a wiki at `https://wiki.example.com`.

## 1. Collect the app's SP details

From the app's SAML settings page or documentation, you need:

- **SP entity ID** (also called issuer, audience or SP identifier): the app's own name for itself, usually a URL such as `https://wiki.example.com/saml/metadata`.
- **ACS URL** (assertion consumer service, reply URL): where miniid posts the sign-in response, such as `https://wiki.example.com/saml/acs`.

Many apps publish both, plus their signing certificate, as **SP metadata XML**. If yours does, download it; miniid can take everything from it.

## 2. Create the client

**In the browser:** admin pages, **Clients → New client**, choose **SAML 2.0**, and fill in the display name, the entity ID, and either the ACS URLs or the SP metadata XML.

![The new client form for SAML](../images/admin-new-client-saml.png)

**With the CLI:**

```sh
miniid client create --realm homelab --protocol saml --name "Wiki" \
  --client-id https://wiki.example.com/saml/metadata \
  --redirect-uri https://wiki.example.com/saml/acs
```

or, with the app's metadata:

```sh
miniid client create --realm homelab --protocol saml --name "Wiki" \
  --client-id https://wiki.example.com/saml/metadata --saml-metadata wiki-sp.xml
```

The metadata must describe the same entity ID as the client. When it includes the SP's signing certificate, miniid checks the signatures of the app's requests.

## 3. Choose the NameID

The **NameID** is how the app identifies a user. Pick what the app expects:

| NameID | Sent as | Use when |
|---|---|---|
| `email` (default) | The user's verified email address | The app identifies users by email. Users without a verified address cannot sign in to it |
| `username` | The username | The app matches users by login name |
| `persistent` | An opaque ID, stable per user and app | The app only needs a stable ID. Each app gets a different value for the same user, so apps cannot match users with each other |

Set it with `--nameid` on `client create` or `client update`, or in the client's page.

## 4. Choose the attributes

Besides the NameID, miniid sends attribute groups, all of them by default:

| Group | Attributes |
|---|---|
| `username` | `username`, `uid` |
| `email` | `email`, `mail`, `eduPersonPrincipalName` (verified addresses only) |
| `name` | `cn`, `givenName`, `sn` |
| `groups` | `groups` |

Send only what the app needs: tick the groups on the client's page, or use `--saml-attributes username,email` (`none` sends none).

## 5. Configure the app

Most apps accept the **IdP metadata URL** and read everything from it:

```
https://id.example.com/realms/homelab/protocol/saml/descriptor
```

If the app asks for the parts separately:

| The app asks for | Give it |
|---|---|
| IdP entity ID / issuer | `https://id.example.com/realms/homelab/protocol/saml/descriptor` (the metadata URL) |
| SSO URL / sign-in URL | `https://id.example.com/realms/homelab/protocol/saml` (Redirect and POST bindings) |
| IdP certificate | The `X509Certificate` in the metadata above |
| Attribute for username, email, name or groups | The attribute names in the table above |

## 6. Try it

Sign in to the app with SSO. You should see the realm's sign-in page, then land in the app as that user.

## Good to know

- Responses are signed with the realm's key and valid for 2 minutes. Requests signed with SHA-1 are refused.
- A signed request is answered only once; a replayed one is refused.
- After you [rotate the realm's signing key](admin-pages.md#settings), apps that stored the IdP certificate need the new metadata.
- Single logout (IdP- or SP-initiated) is not supported yet.

## Troubleshooting

miniid logs the reason for each refused request next to the request line (`level=WARN`).

| You see | Cause and fix |
|---|---|
| "Unknown service provider." | The entity ID in the app's request does not match any SAML client of this realm. Compare the app's SP entity ID with the client ID character by character. |
| "The SAML request could not be processed." | The request is malformed, uses SHA-1, has a bad signature, or names an ACS URL that is not registered. The log line says which. |
| "This application needs a verified email address…" | The client's NameID is `email` and the user has no verified address. Add one, or switch the NameID. |
| The app rejects the response | Usually a certificate or clock issue on the app's side. Re-import the IdP metadata, and check that both machines' clocks are correct: responses expire after 2 minutes. |
