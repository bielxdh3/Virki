import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createOidcAuthRequestMarker, getOidcAuthenticationContext, hasValidOidcAuthorizationQuery, hasValidOidcStateAndNonce, isCurrentActiveUserProjectGrant, isCurrentOidcAuthenticationContext, isOidcAccountEligible, isOidcGrantBoundToInteraction, isOidcInteractionPathBound, OIDC_DISCOVERY_CONFIGURATION, OIDC_SUPPORTED_ACR_VALUES, parseEssentialOidcAcrRequest, readOidcAuthRequestMarker, requiresFreshOidcAuthentication, requiresOidcAssuranceInteraction, requiresOidcMultiFactorAuthentication, requiresProjectAccessInteraction, satisfiesEssentialOidcAcrValues, supportsEssentialOidcAcrValues } from "./authorization-policy";

const activeUserGrant = {
  revokedAt: null,
  user: { role: "USER", isActive: true, accountStatus: "ACTIVE" },
  connection: { enabled: true }
};

test("project authorization requires an active account, client, and grant", () => {
  assert.equal(requiresProjectAccessInteraction("account", "client", true), false);
  assert.equal(requiresProjectAccessInteraction("account", "client", false), true, "missing, revoked, and disabled access is denied");
  assert.equal(requiresProjectAccessInteraction(undefined, "client", true), false);
  assert.equal(requiresProjectAccessInteraction("account", undefined, true), false);
});

test("Google signup return context preserves the exact interaction and registered client", async () => {
  const policy = await import("./authorization-policy") as unknown as {
    createOidcInteractionReturnTo?: (uid: string, marker: string | undefined, clientId: string) => string;
  };
  assert.equal(typeof policy.createOidcInteractionReturnTo, "function",
    "the issuer must bind the OIDC client to the portal's Google return path");
  const returnTo = policy.createOidcInteractionReturnTo!("interaction-123456", "signed-marker", "client-project-a");
  const url = new URL(returnTo, "https://portal.example.test");
  assert.equal(url.origin, "https://portal.example.test");
  assert.equal(url.pathname, "/interaction/interaction-123456");
  assert.equal(url.searchParams.get("virki_auth_request"), "signed-marker");
  assert.equal(url.searchParams.get("oidc_client_id"), "client-project-a");
});

test("virki_idp is limited to signed ID tokens from a Google-authenticated session", async () => {
  const policy = await import("./authorization-policy") as unknown as {
    getVirkiIdpClaim?: (use: string, authenticationMethods: readonly string[]) => Record<string, string>;
  };
  assert.equal(typeof policy.getVirkiIdpClaim, "function",
    "the issuer must derive provider identity from persisted session methods");

  const cases = [
    { label: "Google-authenticated ID token", use: "id_token", methods: ["federated", "google", "otp", "mfa"], expected: { virki_idp: "google" } },
    { label: "Google session without a local factor", use: "id_token", methods: ["federated", "google"], expected: { virki_idp: "google" } },
    { label: "password session with a Google idp_hint", use: "id_token", methods: ["pwd"], expected: {} },
    { label: "federated session without Google provenance", use: "id_token", methods: ["federated"], expected: {} },
    { label: "Google-authenticated UserInfo", use: "userinfo", methods: ["federated", "google", "otp", "mfa"], expected: {} }
  ];
  for (const scenario of cases) {
    assert.deepEqual(policy.getVirkiIdpClaim!(scenario.use, scenario.methods), scenario.expected, scenario.label);
  }
});

test("SSO integration guide documents the additive Google issuer claims without changing ADMIN login", () => {
  const guide = readFileSync(new URL("../../../docs/sso-integration.md", import.meta.url), "utf8");
  assert.match(guide, /ADMIN login does not use Google\./u);
  assert.match(guide, /signed ID Token includes `virki_idp: "google"` only when its persisted session has `google` in `amr`/u);
  assert.match(guide, /the claim is absent for persisted sessions without `google` in `amr`/u);
  assert.match(guide, /Newly completed Google sessions report `google` in their `amr` claim/u);
  assert.match(guide, /without active TOTP or passkey can complete Google sign-in without an email-code page when the project accepts `loa:1`/u);
  assert.match(guide, /a failed or unavailable Google flow returns to the registered project callback with an OIDC error/u);
  assert.match(guide, /`amr: \["federated", "google"\]` and `acr: "urn:virki:loa:1"`/u);
  assert.doesNotMatch(guide, /does not change ADMIN login or the Virki issuer's project OIDC contract/u);
});

test("OIDC authorizes only current active USER grants on enabled connections", () => {
  assert.equal(isCurrentActiveUserProjectGrant(activeUserGrant), true);
  assert.equal(requiresProjectAccessInteraction("user", "client", isCurrentActiveUserProjectGrant(activeUserGrant)), false);

  const legacyAdminGrant = { ...activeUserGrant, user: { ...activeUserGrant.user, role: "ADMIN" } };
  assert.equal(isCurrentActiveUserProjectGrant(legacyAdminGrant), false);
  assert.equal(requiresProjectAccessInteraction("admin", "client", isCurrentActiveUserProjectGrant(legacyAdminGrant)), true, "legacy ADMIN grant rows never authorize project entry");
  assert.equal(isCurrentActiveUserProjectGrant({ ...activeUserGrant, user: { ...activeUserGrant.user, isActive: false } }), false);
  assert.equal(isCurrentActiveUserProjectGrant({ ...activeUserGrant, user: { ...activeUserGrant.user, accountStatus: "INACTIVE" } }), false);
  assert.equal(isCurrentActiveUserProjectGrant({ ...activeUserGrant, connection: { enabled: false } }), false);
  assert.equal(isCurrentActiveUserProjectGrant({ ...activeUserGrant, revokedAt: new Date() }), false);
  assert.equal(isCurrentActiveUserProjectGrant(null), false);
});

test("OIDC account lookup excludes ADMIN and every inactive or blocked account", () => {
  assert.equal(isOidcAccountEligible({ role: "USER", isActive: true, accountStatus: "ACTIVE" }), true);
  assert.equal(isOidcAccountEligible({ role: "ADMIN", isActive: true, accountStatus: "ACTIVE" }), false);
  assert.equal(isOidcAccountEligible({ role: "USER", isActive: false, accountStatus: "ACTIVE" }), false);
  assert.equal(isOidcAccountEligible({ role: "USER", isActive: true, accountStatus: "BLOCKED" }), false);
  assert.equal(isOidcAccountEligible(null), false);
});

test("OIDC state is required and nonce is required for OpenID requests", () => {
  const opaqueValue = "0123456789abcdef";
  assert.equal(hasValidOidcStateAndNonce(opaqueValue, opaqueValue, true), true);
  assert.equal(hasValidOidcStateAndNonce(opaqueValue, "", true), false);
  assert.equal(hasValidOidcStateAndNonce("", "", false), false);
  assert.equal(hasValidOidcStateAndNonce(`${opaqueValue}\n`, opaqueValue, true), false);
});

test("OIDC authorization rejects duplicated query keys before interpreting scope, state, or nonce", () => {
  const base = new URLSearchParams({ client_id: "client", response_type: "code", scope: "openid profile", state: "0123456789abcdef", nonce: "fedcba9876543210" });
  assert.equal(hasValidOidcAuthorizationQuery(base), true);

  for (const key of ["scope", "state", "nonce", "client_id", "redirect_uri", "code_challenge"]) {
    const duplicate = new URLSearchParams(base);
    if (!duplicate.has(key)) duplicate.set(key, "first");
    duplicate.append(key, key === "scope" ? "profile" : "different");
    assert.equal(hasValidOidcAuthorizationQuery(duplicate), false, `${key} must be unambiguous`);
  }

  const splitOpenId = new URLSearchParams({ scope: "profile", state: "0123456789abcdef" });
  splitOpenId.append("scope", "openid");
  assert.equal(hasValidOidcAuthorizationQuery(splitOpenId), false, "a duplicated scope must not waive the OpenID nonce requirement");
  const singleOpenIdWithoutNonce = new URLSearchParams({ scope: "openid profile", state: "0123456789abcdef" });
  assert.equal(hasValidOidcAuthorizationQuery(singleOpenIdWithoutNonce), false);
  const nonOpenId = new URLSearchParams({ scope: "profile", state: "0123456789abcdef" });
  assert.equal(hasValidOidcAuthorizationQuery(nonOpenId), true, "provider applies the final allowed scopes policy");
});

test("OIDC consent may only reuse a provider Grant for the current account and client", () => {
  const grant = { accountId: "current-user", clientId: "project-a" };
  assert.equal(isOidcGrantBoundToInteraction(grant, "current-user", "project-a"), true);
  assert.equal(isOidcGrantBoundToInteraction(grant, "another-user", "project-a"), false);
  assert.equal(isOidcGrantBoundToInteraction(grant, "current-user", "project-b"), false);
  assert.equal(isOidcGrantBoundToInteraction(undefined, "current-user", "project-a"), false);
});

test("OIDC authentication claims report the persisted methods and assurance level", () => {
  assert.deepEqual(OIDC_SUPPORTED_ACR_VALUES, ["urn:virki:loa:1", "urn:virki:loa:2"]);
  assert.deepEqual(OIDC_DISCOVERY_CONFIGURATION.acrValues, OIDC_SUPPORTED_ACR_VALUES);
  assert.deepEqual(OIDC_DISCOVERY_CONFIGURATION.features.claimsParameter, { enabled: true });
  assert.deepEqual(getOidcAuthenticationContext(["pwd"]), { acr: "urn:virki:loa:1", amr: ["pwd"] });
  assert.deepEqual(getOidcAuthenticationContext(["federated", "google"]), { acr: "urn:virki:loa:1", amr: ["federated", "google"] });
  assert.deepEqual(getOidcAuthenticationContext(["pwd", "otp", "mfa"]), { acr: "urn:virki:loa:2", amr: ["pwd", "otp", "mfa"] });
  assert.deepEqual(getOidcAuthenticationContext(["pwd", "mfa", "not allowed!"]), { acr: "urn:virki:loa:2", amr: ["pwd", "mfa"] });
  assert.deepEqual(getOidcAuthenticationContext(["pwd", "otp", "mfa"], ["urn:virki:loa:1"]), { acr: "urn:virki:loa:1", amr: ["pwd", "otp", "mfa"] });
  assert.equal(supportsEssentialOidcAcrValues(["urn:virki:loa:3"]), false);
  assert.equal(supportsEssentialOidcAcrValues(["urn:virki:loa:3", "urn:virki:loa:2"]), true);
  assert.equal(satisfiesEssentialOidcAcrValues(["urn:virki:loa:1"], ["pwd", "otp", "mfa"]), true);
  assert.equal(satisfiesEssentialOidcAcrValues(["urn:virki:loa:2"], ["pwd"]), false);
});

test("essential OIDC ACR parsing keeps essential alternatives separate from voluntary preferences", () => {
  assert.deepEqual(parseEssentialOidcAcrRequest(undefined), { required: false, valid: true, values: [] });
  assert.deepEqual(parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: null } })),
    { required: false, valid: true, values: [] }, "a null ACR claim is voluntary, not malformed essential assurance");
  assert.deepEqual(parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { value: "urn:virki:loa:1" } } })),
    { required: false, valid: true, values: [] }, "a voluntary ACR claim does not become essential");
  assert.deepEqual(parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true, value: "urn:virki:loa:2" } } })),
    { required: true, valid: true, values: ["urn:virki:loa:2"] });
  assert.deepEqual(parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true, values: ["urn:virki:loa:2", "urn:virki:loa:1"] } } })),
    { required: true, valid: true, values: ["urn:virki:loa:2", "urn:virki:loa:1"] });
  assert.deepEqual(parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true } } })),
    { required: true, valid: true, values: ["urn:virki:loa:1", "urn:virki:loa:2"] },
    "an essential ACR request without value or values accepts any supported local ACR");

  for (const acr of [
    { essential: true, value: "urn:virki:loa:2", values: ["urn:virki:loa:1"] },
    { essential: true, value: "" },
    { essential: true, values: [] },
    { essential: true, values: ["urn:virki:loa:2", 1] }
  ]) {
    assert.deepEqual(parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr } })),
      { required: true, valid: false, values: [] }, `malformed essential ACR must be rejected: ${JSON.stringify(acr)}`);
  }
});

test("OIDC provider session assurance, methods, and auth time must match the current central session", () => {
  const authenticatedAt = new Date("2026-10-02T12:00:00.000Z");
  const currentLoginTs = Math.floor(authenticatedAt.getTime() / 1_000);

  assert.equal(isCurrentOidcAuthenticationContext({
    currentAcr: "urn:virki:loa:2",
    currentAmr: ["pwd", "otp", "mfa"],
    currentLoginTs,
    authenticationMethods: ["pwd", "otp", "mfa"],
    authenticatedAt
  }), true);
  assert.equal(isCurrentOidcAuthenticationContext({
    currentAcr: "urn:virki:loa:1",
    currentAmr: ["pwd", "otp", "mfa"],
    currentLoginTs,
    authenticationMethods: ["pwd", "otp", "mfa"],
    authenticatedAt
  }), true, "the provider may persist loa1 when the client requires loa1, even with current MFA methods");
  assert.equal(isCurrentOidcAuthenticationContext({
    currentAcr: "urn:virki:loa:2",
    currentAmr: ["pwd", "otp", "mfa"],
    currentLoginTs: currentLoginTs - 60,
    authenticationMethods: ["pwd"],
    authenticatedAt
  }), false, "a same-user password-only session must not reuse old MFA claims");
  assert.equal(isCurrentOidcAuthenticationContext({
    currentAcr: "urn:virki:loa:1",
    currentAmr: ["pwd"],
    currentLoginTs,
    authenticationMethods: ["pwd"],
    authenticatedAt
  }), true);
  assert.equal(isCurrentOidcAuthenticationContext({
    currentAcr: "urn:virki:loa:1",
    currentAmr: ["pwd"],
    currentLoginTs: currentLoginTs - 1,
    authenticationMethods: ["pwd"],
    authenticatedAt
  }), false, "auth_time must be refreshed after a new central session");
});

test("voluntary OIDC ACR loa:2 does not loop when password authentication cannot provide MFA", () => {
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues: "urn:virki:loa:2", currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd", "otp", "mfa"] }), true);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues: "urn:virki:loa:2", currentAcr: "urn:virki:loa:2", authenticationMethods: ["pwd", "otp", "mfa"] }), false);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues: "urn:virki:loa:2", currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"] }), false);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues: "urn:virki:loa:1", currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"] }), false);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues: "urn:virki:loa:1 urn:virki:loa:2", currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"] }), false,
    "a mixed voluntary preference may use the actually achieved password ACR");
});

test("essential MFA ACR overrides mixed voluntary values only when its own requirement is unmet", () => {
  const requestedAcrValues = "urn:virki:loa:1 urn:virki:loa:2";
  const mfaOnly = parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true, values: ["urn:virki:loa:2"] } } }));
  const passwordAlternative = parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true, values: ["urn:virki:loa:2", "urn:virki:loa:1"] } } }));
  const anySupportedAcr = parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true } } }));
  const unsupported = parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true, value: "urn:virki:loa:3" } } }));
  const malformed = parseEssentialOidcAcrRequest(JSON.stringify({ id_token: { acr: { essential: true, values: ["urn:virki:loa:2", 1] } } }));

  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues, currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"], essentialAcr: mfaOnly }), true);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues, currentAcr: "urn:virki:loa:2", authenticationMethods: ["pwd", "otp", "mfa"], essentialAcr: mfaOnly }), false);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues, currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"], essentialAcr: passwordAlternative }), false);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues: undefined, currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"], essentialAcr: anySupportedAcr }), false);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues, currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"], essentialAcr: unsupported }), true);
  assert.equal(requiresOidcAssuranceInteraction({ requestedAcrValues, currentAcr: "urn:virki:loa:1", authenticationMethods: ["pwd"], essentialAcr: malformed }), true);
});

test("Google no-factor email bypass is denied for loa:2-only requests and reauthentication", async () => {
  assert.equal(requiresOidcMultiFactorAuthentication({}), false);
  assert.equal(requiresOidcMultiFactorAuthentication({ requestedAcrValues: "urn:virki:loa:2" }), true);
  assert.equal(requiresOidcMultiFactorAuthentication({ requestedAcrValues: "urn:virki:loa:1 urn:virki:loa:2" }), false);
  assert.equal(requiresOidcMultiFactorAuthentication({
    essentialAcr: { required: true, valid: true, values: ["urn:virki:loa:2"] }
  }), true);
  assert.equal(requiresOidcMultiFactorAuthentication({
    essentialAcr: { required: true, valid: true, values: ["urn:virki:loa:1", "urn:virki:loa:2"] }
  }), false);
  assert.equal(requiresOidcMultiFactorAuthentication({
    essentialAcr: { required: true, valid: false, values: [] }
  }), true);
});

test("OIDC ACR alternatives allow a fresh password session without an MFA redirect loop", () => {
  const now = new Date("2026-10-27T12:00:00.000Z");
  const requestStartedAtMs = now.getTime();
  const acrValues = "urn:virki:loa:2 urn:virki:loa:1";
  const requiredAcrValues = ["urn:virki:loa:2", "urn:virki:loa:1"];

  assert.equal(requiresOidcAssuranceInteraction({
    requestedAcrValues: acrValues,
    currentAcr: "urn:virki:loa:1",
    authenticationMethods: ["pwd"]
  }), false, "the current password ACR is one of the requested alternatives");
  assert.equal(requiresFreshOidcAuthentication({
    prompt: "login",
    maxAge: undefined,
    requestedAcrValues: acrValues,
    requiredAcrValues,
    requestStartedAtMs,
    authenticatedAt: new Date(requestStartedAtMs + 1),
    authenticationMethods: ["pwd"],
    now
  }), false, "a password-only session completed after prompt=login and satisfies the lower requested ACR");
});

test("OIDC authentication request markers bind proof timestamps to one interaction", () => {
  const key = Buffer.alloc(32, 7);
  const marker = createOidcAuthRequestMarker("interaction_123", 1_798_000_000_000, key);
  assert.equal(readOidcAuthRequestMarker(marker, "interaction_123", key, 1_798_000_000_500), 1_798_000_000_000);
  assert.equal(readOidcAuthRequestMarker(marker, "interaction_other", key, 1_798_000_000_500), null);
  assert.equal(readOidcAuthRequestMarker(`${marker.slice(0, -1)}A`, "interaction_123", key, 1_798_000_000_500), null);
  assert.equal(readOidcAuthRequestMarker(marker, "interaction_123", key, 1_798_000_901_000), null);
});

test("OIDC interaction routes are bound to the interaction selected by the provider cookie", () => {
  assert.equal(isOidcInteractionPathBound("interaction_123", "interaction_123"), true);
  assert.equal(isOidcInteractionPathBound("interaction_other", "interaction_123"), false);
});

test("OIDC prompt=login and max_age require recent central authentication", () => {
  const now = new Date("2026-10-01T12:00:00.000Z");
  const authenticationMethods = ["pwd", "otp", "mfa"];
  const requestStartedAtMs = now.getTime();
  assert.equal(requiresFreshOidcAuthentication({ prompt: "login", maxAge: undefined, requestStartedAtMs, authenticatedAt: new Date(now.getTime() - 5_000), authenticationMethods, now }), true);
  assert.equal(requiresFreshOidcAuthentication({ prompt: "login", maxAge: undefined, requestStartedAtMs, authenticatedAt: now, authenticationMethods, now }), true);
  assert.equal(requiresFreshOidcAuthentication({ prompt: "login", maxAge: undefined, requestStartedAtMs, authenticatedAt: new Date(now.getTime() + 1), authenticationMethods, now }), false);
  assert.equal(requiresFreshOidcAuthentication({ prompt: "consent login", maxAge: undefined, requestStartedAtMs, authenticatedAt: new Date(now.getTime() + 1_000), authenticationMethods, now }), false);
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: 0, requestStartedAtMs, authenticatedAt: now, authenticationMethods, now }), true, "max_age=0 rejects proof from earlier in the same second");
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: 0, requestStartedAtMs, authenticatedAt: new Date(now.getTime() + 1), authenticationMethods, now }), false);
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: "30", requestStartedAtMs, authenticatedAt: new Date(now.getTime() - 31_000), authenticationMethods, now }), true);
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: "30", requestStartedAtMs, authenticatedAt: new Date(now.getTime() - 30_000), authenticationMethods, now }), false);
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: "30", requestStartedAtMs: now.getTime() + 900, authenticatedAt: new Date(now.getTime() + 1_100), authenticationMethods, now }), false, "proof completed after the request remains fresh across a second boundary");
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: 30, requestStartedAtMs, authenticatedAt: new Date(now.getTime() - 31_000), authenticationMethods, now }), true, "numeric default_max_age values are enforced");
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: "invalid", requestStartedAtMs, authenticatedAt: now, authenticationMethods, now }), true);
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: undefined, requestedAcrValues: "urn:virki:loa:2", requestStartedAtMs, authenticatedAt: now, authenticationMethods: ["pwd"], now }), true);
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: undefined, requestedAcrValues: "urn:virki:loa:2", requestStartedAtMs, authenticatedAt: new Date(now.getTime() + 1), authenticationMethods: ["pwd"], now }), false, "one fresh password sign-in must stop repeated login redirects; an essential ACR2 claim still fails its separate assurance check");
  assert.equal(requiresFreshOidcAuthentication({ prompt: undefined, maxAge: undefined, requiredAcrValues: ["urn:virki:loa:2"], requestStartedAtMs, authenticatedAt: now, authenticationMethods: ["pwd"], now }), true);
});
