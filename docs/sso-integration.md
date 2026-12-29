# External OIDC integration

For confidential Node.js / TypeScript relying projects, see [the RP-side SDK and security contract](sso-node-sdk.md). It is an optional external client, not a new Virki authentication surface.

## Client registration

An ADMIN registers an external project under **Hub → Conexões** with a display name, canonical HTTPS origin, exact callback URI list, and enabled state. Virki creates a confidential OIDC client. Its client secret is shown only at creation/rotation and must be stored by the relying project in its own secret store.

The optional portal entry URL belongs to that external project. It must start the project's Authorization Code + PKCE flow against the Virki issuer using the registered client ID and secret. It is a direct project entry point, not a Virki-hosted project page. Do not configure it until the project can complete the OIDC flow. Changing a connection's origin or callback allowlist clears outstanding OIDC artifacts while preserving the user's access grants.

An ADMIN grants each USER entry under **Hub → Acessos**. The portal displays only enabled projects with a live grant. The issuer denies ungranted, disabled, or inactive accounts even when a client already has an authorization interaction in progress.

## Supported protocol

- Issuer: `https://portal.biel.dev.br`
- Discovery: `/.well-known/openid-configuration`
- Authorization Code flow only
- PKCE method: S256, required
- Client authentication: `client_secret_basic`
- OpenID scopes: `openid`, `profile`, `email`
- Claims: subject, verified email state, display name when present, and the session's authentication methods (`amr`) and assurance level (`acr`)
- The signed ID Token includes `virki_idp: "google"` only when that central session was authenticated with Google; the claim is absent for other sessions and from UserInfo. It comes from the persisted session authentication methods, never from `idp_hint`.
- State: required for every authorization request
- Nonce: required for OpenID authorization requests
- Authorization code lifetime: 90 seconds, one-time use, bound to its client. A second exchange of the same code receives `invalid_grant`, and a detected replay revokes tokens issued from that grant
- Access token lifetime: 300 seconds
- Refresh tokens, client credentials, dynamic client registration, request objects, device flow, and introspection are disabled
- Token revocation is supported

Use an exact registered HTTPS redirect URI. Wildcards, HTTP, userinfo, fragments, and noncanonical callback forms are rejected. Each callback URI is an explicit ADMIN trust decision for that client: verify control and intended use of its host before registration, including callbacks hosted on a different origin from the project. Different-origin callbacks are allowed for legitimate federated clients; they are not implicitly trusted merely because another URI or project origin is registered. An authorization request must match an exact URI on its own client, and an administrator must review changes to the list. The project must validate the token signature, issuer, audience/client, expiry, state, nonce, and PKCE verifier, then create its own local session. Do not forward or share Virki cookies.

## Google federated login for USER accounts

Google sign-in is an optional USER portal login method. Configure a Google OAuth web client with the exact redirect URI `https://<portal-host>/api/login/google/callback`. For production, keep only `VIRKI_GOOGLE_OIDC_CLIENT_ID` and `VIRKI_GOOGLE_OIDC_CLIENT_SECRET` in the optional remote `.env.google-oidc` file with owner-only mode `0600`; production Compose loads it only into Hub. Leave the file absent before first provisioning or leave both values blank thereafter to keep the option disabled. Do not put Google OAuth credentials in `.env.oidc-data`, which also reaches the issuer and one-shot migrator. Local development receives the variables from Compose `.env`, mapped only to Hub. Add a separate loopback redirect URI only for local development.

Virki requests the `openid email` scopes, uses Authorization Code with PKCE S256, and validates Google's signed ID token, issuer, audience, expiry, nonce, subject, and email claim types. An account can sign in through a linked Google identity. When an ADMIN enables Google signup for a project connection, an unlinked Google identity can create a new active USER only with a verified, valid email; the new account receives a grant only for that connection. An active USER whose Google identity is already linked can receive that connection's grant even if Google omits `email_verified`. Virki never links an existing account by email and never reactivates a suspended account or revoked grant. Registration attempts have a five-attempt source-address budget per existing rate-limit window, reserved before email and account checks; rejected claims and failed account transactions still consume it. Starting Google authorization has a separate twenty-attempt source-address budget. Link an identity from the USER account security page after a recent Virki MFA or passkey proof; the Google return is accepted for linking only while the browser still presents the same Virki session that started it. Only an OIDC interaction with the issuer-signed `idp_hint=google` context may use the no-factor shortcut. A USER without active TOTP or passkey can complete Google sign-in without an email-code page when the project accepts `loa:1`; a `loa:2`-only request keeps the email step. Active TOTP continues through its TOTP challenge, active passkey keeps the existing email verification, and Google reauthentication keeps its existing proof requirement. Direct Google login without the signed project hint and ordinary password login keep their existing verification flows. ADMIN login does not use Google.

Newly completed Google sessions report `google` in their `amr` claim. A project-initiated session without an additional local factor reports `amr: ["federated", "google"]` and `acr: "urn:virki:loa:1"`. A Google session that completes the existing email or TOTP verification reports `amr: ["federated", "google", "otp", "mfa"]` and `acr: "urn:virki:loa:2"`. The signed ID Token includes `virki_idp: "google"` only when its persisted session has `google` in `amr`; the claim is absent for persisted sessions without `google` in `amr` and from UserInfo. The claim comes from the completed session, never from `idp_hint`.

A relying project may add `idp_hint=google` to its authorization request to ask the portal to use Google for a USER. The issuer binds the hint and assurance request to a signed interaction context; the Hub skips email proof only for that verified context, without a `loa:2`-only requirement or reauthentication. An unknown hint leaves the ordinary portal login available; a failed or unavailable Google flow returns to the registered project callback with an OIDC error instead of stopping on Virki login. The hint does not establish `virki_idp` or authorize a new account: the signed ID Token claim is based on the completed central session, and project access is still checked when the OIDC interaction resumes.

Unlink a Google identity from the same USER account security page. Virki requires the same recent MFA or passkey proof as linking and blocks the change unless a password or active USER passkey remains available for future sign-in. Unlinking works even when Google OAuth credentials have been removed from the host. It cancels pending link attempts and Google login verification ceremonies, revokes other active sessions authenticated with Google, and keeps the freshly verified session performing the unlink active.

## Consent and session behavior

Virki authenticates the user on the portal host. A valid portal session is required at interaction completion. The project access grant is checked server-side at authorization, not inferred from a browser link or client claim. Virki does not receive or enforce project-internal roles.

Sessions authenticated with a password alone report `amr: ["pwd"]` and `acr: "urn:virki:loa:1"`. Sessions completed with an email or TOTP one-time code report `amr: ["pwd", "otp", "mfa"]` and `acr: "urn:virki:loa:2"`. Optional USER passkey-only sessions report `amr: ["webauthn"]`, `acr: "urn:virki:loa:1"`; non-discoverable password-assisted passkeys report `["pwd", "webauthn"]` with the same `loa:1`. User verification by an authenticator does not silently grant administrative elevation or `loa:2`. Existing sessions retain the conservative password-only values until the user authenticates again. The email one-time code counts as the second factor for `urn:virki:loa:2`; it proves control of the registered mailbox, which is weaker than an authenticator app. Projects that need app-based proof must say so with the owner before Virki introduces a distinct assurance value; the current values are not changed silently.

Google federated sessions without an active local factor report `amr: ["federated", "google"]` and `acr: "urn:virki:loa:1"`. Google sessions that complete Virki email or TOTP verification report `amr: ["federated", "google", "otp", "mfa"]` and `acr: "urn:virki:loa:2"`. The signed ID Token carries `virki_idp: "google"` for either completed Google session; password, passkey, and other non-Google sessions omit the claim even if the authorization request contains a Google hint. The Google token itself is not forwarded to projects.

The ID token `auth_time` uses the central session's successful authentication time. Virki requires fresh central proof for `prompt=login` and when `max_age` is exceeded; a stale browser session cannot be re-stamped with the current interaction time. Requests for `urn:virki:loa:2` also trigger fresh login when the active session does not record MFA.

Essential `claims.id_token.acr` requests are honored only when Virki can satisfy one of its supported values (`urn:virki:loa:1` or `urn:virki:loa:2`). Unsupported essential ACR values are denied instead of repeating an interaction without a satisfiable result.

Logout from a project ends that project's local session. OIDC token revocation is available to clients. Central session logout invalidates the Virki session and prevents later authorization interactions from completing; already-issued access tokens expire within their documented lifetime.

In the portal's account security page, a USER can end other active Virki sessions while keeping the current one. This changes only central Virki sessions: previously issued OIDC tokens retain their own expiry, and each relying project's local session has its own lifecycle. A relying project must manage its own logout or token revocation when needed.

## Secret and signing-key handling

Client secrets are encrypted at rest. Disabling a connection clears outstanding transient OIDC artifacts but retains its encrypted secret so the connection can be re-enabled; removing a connection deletes its stored record, and rotating replaces the secret. The issuer's asymmetric signing key and cookie key are kept in private runtime configuration. The issuer exposes public verification keys through its standard JWKS endpoint.

For signing-key rotation, add a new key with a distinct `kid`, publish both public keys during an overlap period, confirm consumers accept the new key, then remove the previous key after all tokens signed by it have expired. Test the complete procedure before applying it in production. Never log or commit private JWK material.
