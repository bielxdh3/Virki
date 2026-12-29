import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { runWithAuditContext, writeAuditLog } from "@virki/auth/audit";
import { SESSION_COOKIE_NAME, cleanupExpiredLoginRateLimits, consumeRateLimitAttemptInTransaction, getSessionByToken, hashAuditIdentifier, hashAuditSessionReference, isTrustedClientAddress, writeAuditLogRequired, type AuthenticatedSession } from "@virki/auth";
import { cleanupExpiredAuthenticationRecords } from "@virki/auth/administration";
import { prisma } from "@virki/database";
import Provider, { interactionPolicy, type Account, type KoaContextWithOIDC } from "oidc-provider";
import { installAuditResponseGate, requireAuditBeforeResponse, useNativeOidcResponse } from "./audit-gate";
import { readInteractionDetailsOrRespond } from "./interaction-error";
import { createProviderEventAudit } from "./provider-audit";
import { OIDC_PROVIDER_SECURITY_CONFIGURATION } from "./provider-security-config";
import { issuerCorsResponsePolicyMiddleware, issuerSensitiveResponseCachePolicyMiddleware, setIssuerSecurityHeaders } from "./http-security";
import { readIssuer, readSigningJwks } from "./issuer-config";
import { OIDC_RATE_LIMIT_RETRY_AFTER_SECONDS, getPublicOidcRateLimitPlan, isInteractionPath, isNonCanonicalOidcEndpointPath, isTokenEndpoint, parseBasicClientId, parseBearerToken, selectAuthPrevalidationRateLimits, selectAuthRateLimits, selectInteractionRateLimits, selectPublicOidcRateLimits, selectRateLimitAudit, selectTokenRateLimits, type RateLimitCheck } from "./rate-limit-policy";
import { deleteExpiredOidcArtifacts, PrismaOidcAdapter } from "./adapter";
import { createPairwiseIdentifier, reencryptPairwiseSubjectMappings, type PairwiseSubjectDatabase } from "./pairwise-subject";
import { createGoogleOidcInteractionContextMarker, readGoogleOidcInteractionContextMarker } from "@virki/auth/google-federation";
import { createOidcAuthRequestMarker, createOidcInteractionReturnTo, getOidcAuthenticationContext, getVirkiIdpClaim, hasValidOidcAuthorizationQuery, isCurrentActiveUserProjectGrant, isCurrentOidcAuthenticationContext, isOidcAccountEligible, isOidcGrantBoundToInteraction, isOidcInteractionPathBound, OIDC_DISCOVERY_CONFIGURATION, OIDC_PROVIDER_CLAIMS, parseEssentialOidcAcrRequest, readOidcAuthRequestMarker, requiresFreshOidcAuthentication, requiresOidcAssuranceInteraction, requiresOidcMultiFactorAuthentication, requiresProjectAccessInteraction, satisfiesEssentialOidcAcrValues, supportsEssentialOidcAcrValues } from "./authorization-policy";

const issuer = readIssuer(process.env);
const signingJwks = readSigningJwks(process.env.VIRKI_OIDC_SIGNING_JWKS);
const cookieKey = readCookieKey(process.env.VIRKI_OIDC_COOKIE_KEY);
const policy = interactionPolicy.base();
const consentPrompt = policy.get("consent");
if (!consentPrompt) throw new Error("OIDC consent policy is unavailable.");

policy.add(new interactionPolicy.Prompt({ name: "virki_session" }, new interactionPolicy.Check(
  "central_session_required",
  "A current Virki portal session is required.",
  async (rawContext) => {
    const context = rawContext as KoaContextWithOIDC;
    const accountId = context.oidc.session?.accountId;
    if (!accountId) return false;
    const token = getCookie(context.req.headers.cookie, SESSION_COOKIE_NAME);
    const session = token ? await getSessionByToken(token) : null;
    if (!session || session.user.id !== accountId) return true;
    return !isCurrentOidcAuthenticationContext({
      currentAcr: getString(context.oidc.acr) ?? undefined,
      currentAmr: context.oidc.amr,
      currentLoginTs: context.oidc.session?.loginTs,
      authenticationMethods: session.authenticationMethods,
      authenticatedAt: session.createdAt
    });
  }
)), 0);

policy.add(new interactionPolicy.Prompt({ name: "virki_project_access" }, new interactionPolicy.Check(
  "active_project_grant",
  "Project access is not enabled.",
  "access_denied",
  async (rawContext) => {
    const context = rawContext as KoaContextWithOIDC;
    const accountId = context.oidc.session?.accountId;
    const clientId = context.oidc.client?.clientId;
    if (!accountId || !clientId) return false;
    const hasActiveGrant = await hasActiveProjectGrant(accountId, clientId);
    return requiresProjectAccessInteraction(accountId, clientId, hasActiveGrant);
  }
)), 1);

policy.add(new interactionPolicy.Prompt({ name: "virki_assurance" }, new interactionPolicy.Check(
  "multi_factor_assurance_required",
  "Multi-factor authentication is required.",
  async (rawContext) => {
    const context = rawContext as KoaContextWithOIDC;
    const accountId = context.oidc.session?.accountId;
    if (!accountId) return false;
    const token = getCookie(context.req.headers.cookie, SESSION_COOKIE_NAME);
    const session = token ? await getSessionByToken(token) : null;
    if (!session || session.user.id !== accountId) return false;
    // Use the provider-validated original claims because acr_values normalization can replace an essential ACR claim.
    return requiresOidcAssuranceInteraction({
      requestedAcrValues: getString(context.oidc.params?.acr_values) ?? undefined,
      currentAcr: getString(context.oidc.acr) ?? undefined,
      authenticationMethods: session.authenticationMethods,
      essentialAcr: parseEssentialOidcAcrRequest(context.oidc.params?.claims)
    });
  }
)), 2);

consentPrompt.checks.add(new interactionPolicy.Check(
  "virki_project_grant",
  "Project access is not enabled.",
  "access_denied",
  async (rawContext) => {
    const context = rawContext as KoaContextWithOIDC;
    const accountId = context.oidc.session?.accountId;
    if (!accountId) return false;
    const clientId = context.oidc.client?.clientId;
    return !clientId || !(await hasActiveProjectGrant(accountId, clientId));
  }
));

const provider = new Provider(issuer, {
  ...OIDC_DISCOVERY_CONFIGURATION,
  clientBasedCORS: OIDC_PROVIDER_SECURITY_CONFIGURATION.clientBasedCORS,
  extraParams: { idp_hint: null },
  adapter: (model) => new PrismaOidcAdapter(model),
  pairwiseIdentifier: createPairwiseIdentifier(prisma as unknown as PairwiseSubjectDatabase),
  clients: [],
  clientDefaults: {
    grant_types: ["authorization_code"],
    response_types: ["code"],
    token_endpoint_auth_method: "client_secret_basic",
    id_token_signed_response_alg: "ES256"
  },
  scopes: ["openid", "profile", "email"],
  claims: OIDC_PROVIDER_CLAIMS,
  features: {
    ...OIDC_PROVIDER_SECURITY_CONFIGURATION.features,
    devInteractions: { enabled: false },
    clientCredentials: { enabled: false },
    registration: { enabled: false },
    registrationManagement: { enabled: false },
    ...OIDC_DISCOVERY_CONFIGURATION.features,
    deviceFlow: { enabled: false },
    introspection: { enabled: false },
    revocation: { enabled: true }
  },
  pkce: OIDC_PROVIDER_SECURITY_CONFIGURATION.pkce,
  ttl: {
    AuthorizationCode: 90,
    AccessToken: 300
  },
  cookies: {
    keys: [cookieKey],
    long: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" },
    short: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" }
  },
  jwks: signingJwks,
  interactions: {
    policy,
    url: (rawContext, interaction) => {
      const context = rawContext as KoaContextWithOIDC;
      const startedAtMs = authorizationRequestStartedAt.get(context);
      if (startedAtMs === undefined) return `/interaction/${interaction.uid}`;
      const marker = createOidcAuthRequestMarker(interaction.uid, startedAtMs, Buffer.from(cookieKey, "base64url"));
      const clientId = getString(interaction.params.client_id);
      const googleHint = getString(interaction.params.idp_hint) === "google";
      const essentialAcr = parseEssentialOidcAcrRequest(interaction.params.claims);
      let googleContextMarker: string | undefined;
      if (clientId) {
        try {
          googleContextMarker = createGoogleOidcInteractionContextMarker({
            uid: interaction.uid,
            clientId,
            startedAtMs,
            googleIdpHint: googleHint,
            requiresMfa: requiresOidcMultiFactorAuthentication({
              requestedAcrValues: getString(interaction.params.acr_values) ?? undefined,
              essentialAcr
            })
          }, process.env.VIRKI_OIDC_ADAPTER_KEY ?? "");
        } catch {
          // The optional shortcut fails closed when shared context signing is unavailable.
        }
      }
      const returnTo = new URL(`/interaction/${interaction.uid}`, "https://portal.invalid");
      returnTo.searchParams.set("virki_auth_request", marker);
      if (googleContextMarker) returnTo.searchParams.set("virki_google_context", googleContextMarker);
      return `${returnTo.pathname}${returnTo.search}`;
    }
  },
  findAccount: async (context, id): Promise<Account | undefined> => {
    const user = await prisma.user.findUnique({ where: { id }, select: { id: true, email: true, displayName: true, emailVerifiedAt: true, role: true, isActive: true, accountStatus: true } });
    if (!user || !isOidcAccountEligible(user)) return undefined;
    return {
      accountId: user.id,
      async claims(use) {
        return {
          sub: user.id,
          email: user.email,
          email_verified: Boolean(user.emailVerifiedAt),
          ...getVirkiIdpClaim(use, context.oidc.authorizationCode?.amr ?? []),
          ...(user.displayName ? { name: user.displayName } : {})
        };
      }
    };
  }
});

let securityDataCleanupRunning = false;
let pairwiseSubjectKeyReencryptionComplete = !process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS;
async function cleanupExpiredSecurityData(): Promise<void> {
  if (securityDataCleanupRunning) return;
  securityDataCleanupRunning = true;
  if (!pairwiseSubjectKeyReencryptionComplete && process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS) {
    try {
      await reencryptPairwiseSubjectMappings(prisma as unknown as PairwiseSubjectDatabase);
      pairwiseSubjectKeyReencryptionComplete = true;
      console.info("Persistent OIDC subject mappings were re-encrypted.");
    } catch {
      console.error("Persistent OIDC subject key re-encryption failed.");
    }
  }
  try {
    const now = new Date();
    await Promise.all([deleteExpiredOidcArtifacts(prisma, now), cleanupExpiredLoginRateLimits(now), cleanupExpiredAuthenticationRecords(now)]);
  } catch {
    console.error("Expired security data cleanup failed.");
  } finally {
    securityDataCleanupRunning = false;
  }
}

void cleanupExpiredSecurityData();
const securityDataCleanupTimer = setInterval(() => void cleanupExpiredSecurityData(), 15 * 60 * 1_000);
securityDataCleanupTimer.unref();

provider.proxy = true;
provider.use(issuerCorsResponsePolicyMiddleware);
provider.use(issuerSensitiveResponseCachePolicyMiddleware);
const authorizationRequestStartedAt = new WeakMap<object, number>();
let lastRateLimitStorageOutageLogMs = 0;
provider.use(async (rawContext, next) => {
  const context = rawContext as KoaContextWithOIDC;
  if (isNonCanonicalOidcEndpointPath(context.path)) {
    context.status = 404;
    context.body = { error: "invalid_request" };
    return;
  }
  if (context.path === "/auth") {
    authorizationRequestStartedAt.set(context, Date.now());
    if (await rateLimitRequest(context, (address) => selectAuthPrevalidationRateLimits(address, context.path) ?? [])) return;
    if (context.method !== "GET") {
      context.status = 405;
      context.set("Allow", "GET");
      context.body = { error: "invalid_request" };
      return;
    }
    authorizationRequestStartedAt.set(context, Date.now());
    if (!hasValidOidcAuthorizationQuery(new URL(context.req.url ?? "/auth", issuer).searchParams)) {
      context.status = 400;
      context.body = { error: "invalid_request", error_description: "Invalid or ambiguous authorization parameters." };
      return;
    }
    const sessionCookie = getCookie(context.req.headers.cookie, SESSION_COOKIE_NAME);
    const sessionResult = await resolveRateLimitSession(context, sessionCookie);
    if (!sessionResult.ok) return;
    if (await rateLimitRequest(context, (address) => [selectAuthRateLimits(address, sessionResult.session?.id ?? null)[1]])) return;
  } else if (isTokenEndpoint(context.method, context.path)) {
    const authorization = getString(context.req.headers.authorization) ?? undefined;
    if (await rateLimitRequest(context, (address) => [selectTokenRateLimits(address, null)[0]])) return;
    const clientId = parseBasicClientId(authorization);
    let registeredClientId: string | null = null;
    if (clientId !== "invalid") {
      try {
        registeredClientId = (await prisma.projectConnection.findUnique({ where: { clientId }, select: { clientId: true } }))?.clientId ?? null;
      } catch {
        respondRateLimitStorageUnavailable(context);
        return;
      }
    }
    if (await rateLimitRequest(context, (address) => [selectTokenRateLimits(address, registeredClientId)[1]])) return;
  } else {
    const rateLimitPlan = getPublicOidcRateLimitPlan(context.method, context.path);
    if (rateLimitPlan) {
      const { endpoint, sourceOnly } = rateLimitPlan;
      if (await rateLimitRequest(context, (address) => [selectPublicOidcRateLimits(address, null, endpoint)[0]])) return;
      if (!sourceOnly) {
        const sessionCookie = getCookie(context.req.headers.cookie, SESSION_COOKIE_NAME);
        const bearerAuthorization = getString(context.req.headers.authorization) ?? undefined;
        const presentedBearer = endpoint === "userinfo" ? parseBearerToken(bearerAuthorization) : null;
        let validatedBearerToken: string | null = null;
        let session: AuthenticatedSession | null = null;
        try {
          if (presentedBearer) {
            if (await provider.AccessToken.find(presentedBearer)) validatedBearerToken = presentedBearer;
          } else if (sessionCookie) {
            session = await getSessionByToken(sessionCookie);
          }
        } catch {
          respondRateLimitStorageUnavailable(context);
          return;
        }
        if (await rateLimitRequest(context, (address) => [selectPublicOidcRateLimits(
          address,
          presentedBearer ? null : session?.id ?? null,
          endpoint,
          validatedBearerToken ?? undefined
        )[1]])) return;
      }
    }
  }

  const match = isInteractionPath(context.path) ? context.path.match(/^\/interaction\/([A-Za-z0-9_-]{8,80})$/u) : null;
  if (match) {
    if (context.method !== "GET") {
      context.status = 405;
      context.set("Allow", "GET");
      context.body = { error: "invalid_request" };
      return;
    }
    const sessionCookie = getCookie(context.req.headers.cookie, SESSION_COOKIE_NAME);
    if (await rateLimitRequest(context, (address) => [selectInteractionRateLimits(address, null)[0]])) return;
    const sessionResult = await resolveRateLimitSession(context, sessionCookie);
    if (!sessionResult.ok) return;
    if (await rateLimitRequest(context, (address) => [selectInteractionRateLimits(address, sessionResult.session?.id ?? null)[1]])) return;
    await handleInteraction(context, match[1]);
    return;
  }
  await next();
});

provider.on("authorization.success", (context) => {
  const oidc = (context as KoaContextWithOIDC).oidc;
  requireAuditBeforeResponse((context as KoaContextWithOIDC).res, writeAuditLogRequired({
    eventType: "SSO_AUTHORIZATION_ISSUED",
    result: "SUCCESS",
    actorUserId: oidc.session?.accountId,
    resource: "sso.authorization",
    message: "Project authorization code issued.",
    metadata: oidc.client ? { clientRef: hashAuditIdentifier(oidc.client.clientId) } : undefined
  }));
});

provider.on("authorization.error", (rawContext, error) => {
  const context = rawContext as KoaContextWithOIDC;
  const clientId = context.oidc.client?.clientId;
  requireAuditBeforeResponse(context.res, writeAuditLogRequired({
    eventType: "SSO_AUTHORIZATION_DENIED",
    result: "FAILURE",
    actorUserId: context.oidc.session?.accountId,
    resource: "sso.authorization",
    message: "OIDC authorization request rejected.",
    metadata: { ...(clientId ? { clientRef: hashAuditIdentifier(clientId) } : {}), error: safeOidcError(error) }
  }));
});

provider.on("grant.success", (rawContext) => {
  const context = rawContext as KoaContextWithOIDC;
  const clientId = context.oidc.client?.clientId;
  requireAuditBeforeResponse(context.res, writeAuditLogRequired({
    eventType: "SSO_TOKEN_ISSUED",
    result: "SUCCESS",
    actorUserId: context.oidc.entities.Grant?.accountId ?? context.oidc.entities.Account?.accountId,
    resource: "sso.token",
    message: "OIDC token response issued.",
    metadata: clientId ? { clientRef: hashAuditIdentifier(clientId) } : undefined
  }));
});

provider.on("grant.error", (rawContext) => {
  const context = rawContext as KoaContextWithOIDC;
  const clientId = context.oidc.client?.clientId;
  requireAuditBeforeResponse(context.res, writeAuditLogRequired({
    eventType: "SSO_TOKEN_REJECTED",
    result: "FAILURE",
    actorUserId: context.oidc.entities.Grant?.accountId ?? context.oidc.entities.Account?.accountId,
    resource: "sso.token",
    message: "OIDC token request rejected.",
    metadata: clientId ? { clientRef: hashAuditIdentifier(clientId) } : undefined
  }));
});

provider.on("userinfo.error", (rawContext, error) => auditProviderEvent("userinfo.error", rawContext, error));
provider.on("revocation.error", (rawContext, error) => auditProviderEvent("revocation.error", rawContext, error));
provider.on("end_session.success", (rawContext) => auditProviderEvent("end_session.success", rawContext));
provider.on("end_session.error", (rawContext, error) => auditProviderEvent("end_session.error", rawContext, error));
provider.on("end_session_confirm.error", (rawContext, error) => auditProviderEvent("end_session_confirm.error", rawContext, error));
provider.on("end_session_success.error", (rawContext, error) => auditProviderEvent("end_session_success.error", rawContext, error));
provider.on("server_error", (rawContext, error) => auditProviderEvent("server_error", rawContext, error));

const port = Number(process.env.OIDC_ISSUER_PORT ?? "3003");
if (!Number.isSafeInteger(port) || port < 1024 || port > 65535) throw new Error("OIDC issuer port is invalid.");
const bindAddress = process.env.VIRKI_OIDC_BIND_ADDRESS ?? "0.0.0.0";
if (bindAddress !== "0.0.0.0" && bindAddress !== "127.0.0.1") throw new Error("OIDC issuer bind address is invalid.");
const providerCallback = provider.callback();
const server = createServer((request, response) => {
  setIssuerSecurityHeaders(response);
  installAuditResponseGate(response);
  const requestId = randomUUID();
  response.setHeader("x-virki-request-id", requestId);
  let path: string;
  try {
    path = new URL(request.url ?? "/", issuer).pathname;
  } catch {
    response.statusCode = 400;
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Content-Type", "text/plain; charset=utf-8");
    response.end("Bad Request");
    return;
  }
  const route = /^\/(?:token(?:\/revocation)?|auth|jwks|me|session\/end)$/u.test(path) ? path : /^\/(?:interaction|auth)\/[A-Za-z0-9_-]{8,80}$/u.test(path) ? `/${path.split("/")[1]}/:id` : undefined;
  runWithAuditContext({ requestId, service: "issuer", route, method: request.method }, () => providerCallback(request, response));
});
server.listen(port, bindAddress, () => {
  console.log("Virki OIDC issuer ready.");
});

async function handleInteraction(context: KoaContextWithOIDC, uid: string): Promise<void> {
  const interactionResult = await readInteractionDetailsOrRespond(context, () => provider.interactionDetails(context.req, context.res));
  if (!interactionResult.ok) return;
  const interaction = interactionResult.value;
  if (!isOidcInteractionPathBound(uid, interaction.uid)) {
    context.status = 400;
    context.body = { error: "invalid_request" };
    return;
  }
  await writeAuditLog({ eventType: "SSO_INTERACTION_STARTED", result: "INFO", resource: "sso.interaction", metadata: { requestRef: hashAuditIdentifier(uid) } });
  // oidc-provider turns acr_values into claims.id_token.acr.values after parsing
  // the claims parameter. Keep the raw essential request as a hard requirement
  // even when that normalization replaces the original claim object.
  const essentialAcr = parseEssentialOidcAcrRequest(interaction.params.claims);
  if (essentialAcr.required && (!essentialAcr.valid || !supportsEssentialOidcAcrValues(essentialAcr.values))) {
    await denyInteraction(context);
    return;
  }
  const authRequestStartedAtMs = readOidcAuthRequestMarker(
    getString(context.query.virki_auth_request) ?? undefined,
    uid,
    Buffer.from(cookieKey, "base64url")
  );
  const clientId = getString(interaction.params.client_id);
  if (!clientId) {
    await denyInteraction(context);
    return;
  }
  const googleContextValue = getString(context.query.virki_google_context) ?? undefined;
  const googleContext = readGoogleOidcInteractionContextMarker(
    googleContextValue,
    uid,
    clientId,
    process.env.VIRKI_OIDC_ADAPTER_KEY
  );
  const interactionReturnTo = createOidcInteractionReturnTo(
    uid,
    authRequestStartedAtMs !== null ? getString(context.query.virki_auth_request) ?? "" : undefined,
    clientId,
    googleContext ? googleContextValue : undefined
  );

  if (context.query.virki_login_error !== undefined) {
    if (getString(context.query.virki_login_error) !== "google" || authRequestStartedAtMs === null) {
      context.status = 400;
      context.body = { error: "invalid_request" };
      return;
    }
    await denyGoogleLoginInteraction(context);
    return;
  }

  // The rate-limit bucket lookup may have taken time; re-read the session at the
  // authorization boundary so revocation during limiter work cannot authorize.
  const sessionToken = getCookie(context.req.headers.cookie, SESSION_COOKIE_NAME);
  const session = sessionToken ? await getSessionByToken(sessionToken) : null;
  if (!session) {
    const login = new URL("/login", issuer);
    login.searchParams.set("returnTo", interactionReturnTo);
    if (getString(interaction.params.idp_hint) === "google") login.searchParams.set("idp_hint", "google");
    context.status = 303;
    context.redirect(login.href);
    return;
  }

  if (["login", "virki_session", "virki_assurance"].includes(interaction.prompt.name) && requiresFreshOidcAuthentication({
    prompt: getString(interaction.params.prompt) ?? undefined,
    maxAge: getStringOrNumber(interaction.params.max_age),
    requestedAcrValues: getString(interaction.params.acr_values) ?? undefined,
    requiredAcrValues: essentialAcr.values,
    authenticationMethods: session.authenticationMethods,
    requestStartedAtMs: authRequestStartedAtMs ?? undefined,
    authenticatedAt: session.createdAt
  })) {
    if (authRequestStartedAtMs === null) {
      await denyInteraction(context);
      return;
    }
    const login = new URL("/login", issuer);
    login.searchParams.set("returnTo", interactionReturnTo);
    if (getString(interaction.params.idp_hint) === "google") login.searchParams.set("idp_hint", "google");
    login.searchParams.set("reauth", "1");
    context.status = 303;
    context.redirect(login.href);
    return;
  }

  if (essentialAcr.required && !satisfiesEssentialOidcAcrValues(essentialAcr.values, session.authenticationMethods)) {
    await denyInteraction(context);
    return;
  }

  if (["login", "virki_session", "virki_assurance"].includes(interaction.prompt.name) || interaction.session?.accountId !== session.user.id) {
    const authentication = getOidcAuthenticationContext(session.authenticationMethods, essentialAcr.values);
    requireAuditBeforeResponse(context.res, writeAuditLogRequired({ eventType: "SSO_INTERACTION_COMPLETED", result: "SUCCESS", actorUserId: session.user.id, actorRole: session.user.role === "USER" ? "USER" : undefined, sessionRef: hashAuditSessionReference(session.id), resource: "sso.interaction", metadata: { requestRef: hashAuditIdentifier(uid) } }));
    useNativeOidcResponse(context);
    await provider.interactionFinished(context.req, context.res, {
      login: { accountId: session.user.id, ts: Math.floor(session.createdAt.getTime() / 1_000), ...authentication }
    }, { mergeWithLastSubmission: false });
    return;
  }

  if (interaction.prompt.name !== "consent") {
    await denyInteraction(context);
    return;
  }

  if (!clientId || !(await hasActiveProjectGrant(session.user.id, clientId))) {
    requireAuditBeforeResponse(context.res, writeAuditLogRequired({
      eventType: "SSO_AUTHORIZATION_DENIED",
      result: "FAILURE",
      actorUserId: session.user.id,
      resource: "sso.authorization",
      message: "Project access was not granted.",
      metadata: { clientRef: clientId ? hashAuditIdentifier(clientId) : null }
    }));
    await denyInteraction(context);
    return;
  }

  const existingGrant = interaction.grantId ? await provider.Grant.find(interaction.grantId) : undefined;
  if (existingGrant && !isOidcGrantBoundToInteraction(existingGrant, session.user.id, clientId)) {
    await denyInteraction(context);
    return;
  }
  const grant = existingGrant ?? new provider.Grant({ accountId: session.user.id, clientId });
  grant.addOIDCScope("openid profile email");
  const missingClaims = interaction.prompt.details.missingOIDCClaims;
  if (Array.isArray(missingClaims) && missingClaims.every((claim) => typeof claim === "string")) grant.addOIDCClaims(missingClaims);
  const grantId = await grant.save();
  requireAuditBeforeResponse(context.res, writeAuditLogRequired({ eventType: "SSO_INTERACTION_COMPLETED", result: "SUCCESS", actorUserId: session.user.id, actorRole: "USER", sessionRef: hashAuditSessionReference(session.id), resource: "sso.interaction", metadata: { requestRef: hashAuditIdentifier(uid) } }));
  useNativeOidcResponse(context);
  await provider.interactionFinished(context.req, context.res, { consent: { grantId } }, { mergeWithLastSubmission: true });
}

function auditProviderEvent(eventName: string, rawContext: unknown, error?: unknown): void {
  if (!rawContext || typeof rawContext !== "object") return;
  const context = rawContext as KoaContextWithOIDC;
  const record = createProviderEventAudit(eventName, context, error);
  if (!record) return;
  requireAuditBeforeResponse(context.res, writeAuditLogRequired(record));
}

async function denyInteraction(context: KoaContextWithOIDC): Promise<void> {
  await writeAuditLog({ eventType: "SSO_INTERACTION_DENIED", result: "DENIED", resource: "sso.interaction" });
  useNativeOidcResponse(context);
  await provider.interactionFinished(context.req, context.res, {
    error: "access_denied",
    error_description: "Access denied."
  }, { mergeWithLastSubmission: false });
}

async function denyGoogleLoginInteraction(context: KoaContextWithOIDC): Promise<void> {
  await writeAuditLog({ eventType: "SSO_INTERACTION_DENIED", result: "FAILURE", resource: "sso.interaction", message: "Google login could not be completed." });
  useNativeOidcResponse(context);
  await provider.interactionFinished(context.req, context.res, {
    error: "access_denied",
    error_description: "Google login could not be completed."
  }, { mergeWithLastSubmission: false });
}

async function hasActiveProjectGrant(userId: string, clientId: string): Promise<boolean> {
  const grant = await prisma.userProjectGrant.findFirst({
    where: { userId, connection: { clientId } },
    select: {
      revokedAt: true,
      user: { select: { role: true, isActive: true, accountStatus: true } },
      connection: { select: { enabled: true } }
    }
  });
  return isCurrentActiveUserProjectGrant(grant);
}

/** Returns true when the request was answered (503 or 429). Public traffic always arrives via Cloudflare. */
async function rateLimitRequest(context: KoaContextWithOIDC, select: (address: string) => RateLimitCheck[]): Promise<boolean> {
  const clientAddress = getString(context.req.headers["cf-connecting-ip"]) ?? undefined;
  if (process.env.NODE_ENV === "production" && !isTrustedClientAddress(clientAddress)) {
    await writeRateLimitAuditOnce(context.req.socket.remoteAddress ?? "unknown", new Date(), "unavailable");
    respondRateLimitStorageUnavailable(context);
    return true;
  }
  if (!isTrustedClientAddress(clientAddress)) return false;
  const now = new Date();
  let allowed: boolean;
  try {
    allowed = await prisma.$transaction(async (transaction) => {
      for (const check of select(clientAddress)) {
        const attempt = await consumeRateLimitAttemptInTransaction(transaction, check.identifier, now, check.maxAttempts);
        if (!attempt.allowed) return false;
      }
      return true;
    });
  } catch {
    respondRateLimitStorageUnavailable(context);
    return true;
  }
  if (allowed) return false;
  await writeRateLimitAuditOnce(clientAddress, now, "rate-limited");
  context.status = 429;
  context.set("Retry-After", String(OIDC_RATE_LIMIT_RETRY_AFTER_SECONDS));
  context.body = { error: "temporarily_unavailable" };
  return true;
}

async function resolveRateLimitSession(
  context: KoaContextWithOIDC,
  sessionToken: string | null
): Promise<{ ok: true; session: AuthenticatedSession | null } | { ok: false }> {
  if (!sessionToken) return { ok: true, session: null };
  try {
    return { ok: true, session: await getSessionByToken(sessionToken) };
  } catch {
    respondRateLimitStorageUnavailable(context);
    return { ok: false };
  }
}

function respondRateLimitStorageUnavailable(context: KoaContextWithOIDC): void {
  // Never expose a DB exception, Authorization header, source IP or session identifier.
  const timestamp = Date.now();
  if (timestamp - lastRateLimitStorageOutageLogMs >= 60_000) {
    lastRateLimitStorageOutageLogMs = timestamp;
    console.error("OIDC rate limiter storage unavailable; refusing request with 503.");
  }
  context.status = 503;
  context.set("Retry-After", String(OIDC_RATE_LIMIT_RETRY_AFTER_SECONDS));
  context.body = { error: "temporarily_unavailable" };
}

async function writeRateLimitAuditOnce(clientAddress: string, now: Date, reason: "rate-limited" | "unavailable"): Promise<void> {
  const auditCheck = selectRateLimitAudit(clientAddress);
  try {
    const attempt = await prisma.$transaction((transaction) =>
      consumeRateLimitAttemptInTransaction(transaction, auditCheck.identifier, now, auditCheck.maxAttempts)
    );
    if (!attempt.allowed) return;
  } catch {
    return;
  }
  try {
    await writeAuditLog({ eventType: "RATE_LIMIT_REACHED", result: "DENIED", reason, resource: "sso.rate-limit" });
  } catch {
    // Keep throttling effective if this optional denial audit cannot be stored.
  }
}

function readCookieKey(value: string | undefined): string {
  if (!value || !/^[A-Za-z0-9_-]{43}$/u.test(value) || Buffer.from(value, "base64url").length !== 32) throw new Error("OIDC cookie key is unavailable.");
  return value;
}

function getCookie(header: string | undefined, name: string): string | null {
  for (const part of (header ?? "").split(";")) {
    const separator = part.indexOf("=");
    if (separator > 0 && part.slice(0, separator).trim() === name) return part.slice(separator + 1).trim();
  }
  return null;
}

function getString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function getStringOrNumber(value: unknown): string | number | undefined {
  return typeof value === "string" || typeof value === "number" ? value : undefined;
}

function safeOidcError(value: unknown): string {
  if (!value || typeof value !== "object") return "invalid_request";
  const code = (value as { error?: unknown }).error;
  return typeof code === "string" && /^[a-z_]{3,40}$/u.test(code) ? code : "invalid_request";
}
