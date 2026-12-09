# Managing a realm in the browser

Every realm has admin pages at `/realms/<realm>/admin`, for example `https://id.example.com/realms/homelab/admin`. Users with the **administrator** flag use them to manage the realm's users, apps and settings. An administrator manages their own realm only; creating and deleting realms stays with the [CLI](../reference/cli.md).

## Getting in

Make the first administrator with the CLI when you create the realm:

```sh
miniid user create --realm homelab --username admin --email you@example.com --admin
```

or give an existing user the flag:

```sh
miniid user update --realm homelab alice --admin=true
```

Then open the admin URL, or sign in to the account page (`/realms/homelab/account`) and choose **Manage this realm**. After that, administrators can make other users of the realm administrators from the pages themselves.

The admin pages need a sign-in from the last hour. After an hour, miniid asks for the password again before showing them, even if the session is still valid.

## Users

**Users** lists everyone in the realm. Administrators are marked, and an address that is not verified is flagged.

![The users list](../images/admin-users.png)

**New user** asks for a username, a password and, optionally, the profile fields below. Need a password to hand out? `miniid generate password` prints a strong one.

Select a user to edit them:

![Editing a user](../images/admin-user.png)

- **Email** and **Email address is verified.** Only verified addresses are used: for signing in by email, in the `email` claim (with `email_verified`), and in SAML email attributes. miniid sends no email, so you decide what is verified. Addresses are unique within a realm, ignoring case.
- **First and last name** go into the `name`, `given_name` and `family_name` claims and the SAML name attributes.
- **Groups** is a comma-separated list. Apps receive it as the `groups` claim (OIDC, with the `groups` scope) or attribute (SAML), and most map it to roles, as in the [Grafana example](connect-oidc-app.md#example-grafana).
- **Administrator of this realm** gives access to these pages.
- **Disabled** stops the user from signing in and ends their sessions.
- **Set password** replaces the password and signs the user out everywhere. Users change their own password on the account page.
- **Sign out everywhere** ends the user's sessions and revokes their refresh tokens. Apps that check access tokens themselves accept tokens they already have until those expire (5 minutes by default).
- **Delete** removes the user, their sessions and tokens.

## Clients

A **client** is an app that signs users in through miniid. **Clients** lists them with their protocol and type:

![The clients list](../images/admin-clients.png)

**New client** opens a form that changes with the protocol you pick. For **OpenID Connect**:

![The new client form for OpenID Connect](../images/admin-new-client.png)

- **Display name** is required; it is how you recognise the app here.
- **Client ID** is filled in from the display name as you type (`Home Assistant` becomes `home-assistant`). **Generate** brings back the name-based ID, and pressed again makes a fresh one with a random ending. You can also type your own, for apps that dictate their client ID.
- **Redirect URIs** come from the app's documentation, usually under "callback URL" or "redirect URL". They are matched exactly, so copy them character for character.
- **Public client** is for apps without a server side (single-page apps, mobile and desktop apps). They get no secret and must use PKCE. Leave it unticked for self-hosted web apps.

For **SAML** the form asks for the service provider's details instead:

![The new client form for SAML](../images/admin-new-client-saml.png)

- **Entity ID** is the service provider's own identifier, usually its metadata URL.
- **ACS URLs** may be left empty when you paste the SP's metadata XML, which lists them.
- **NameID** and **attributes** decide what the app learns about users; see [Connecting a SAML app](connect-saml-app.md).

When you create a confidential OIDC client, miniid shows its **client secret once**:

![A new client with its secret](../images/admin-client-created.png)

Copy it into the app straight away: miniid stores only a hash of it. If you lose it, **Rotate secret** makes a new one, and the old one stops working at once.

The client page also edits the display name and URIs, and **Delete client** removes the app; tokens it holds stop working.

## Settings

![The realm settings](../images/admin-settings.png)

- **Display name** is shown on the sign-in and account pages.
- **Sign in with** chooses what the sign-in form accepts: username or email, username only, or email only. Email sign-in matches verified addresses only.
- **Logo URL** and **Custom CSS** brand the sign-in pages; see [Branding the sign-in pages](branding.md). They are not applied to the admin pages, so a broken stylesheet cannot lock you out.
- **Token and session lifetimes**, in seconds: access tokens (default 300, 5 minutes), refresh tokens (default 2592000, 30 days) and the SSO session (default 604800, 7 days).
- **Rotate signing key** makes a new key for signing tokens and SAML responses. The previous key stays published, so tokens it signed keep working until they expire. SAML apps that store the IdP certificate need the new metadata.

### Signing in with username or email

**Sign in with** decides what users type on the sign-in page:

- **Username or email** (the default for new realms): input that matches a verified email address is treated as an email first, then as a username.
- **Username only.**
- **Email only**: users without a verified address cannot sign in until they get one.

Only addresses marked verified match. A user with an unverified address signs in with their username, unless the realm is email-only. Failed attempts count against the account, whichever identifier was typed. The same mode can be set with `miniid realm update homelab --login-with username|email|username_or_email`.

## Guard rails

So that an administrator cannot lock themselves out by accident, they cannot remove their own administrator flag, disable or delete themselves, or switch the realm to email-only sign-in while they have no verified address. Another administrator, or the CLI, can.

Every form is protected against cross-site request forgery, and every change is logged with the realm and the administrator who made it, for example:

```
time=... level=INFO msg="admin: user created" realm=homelab admin=admin user=bob is_admin=false
```
