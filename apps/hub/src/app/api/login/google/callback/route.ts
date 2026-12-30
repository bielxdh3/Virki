import { NextResponse } from "next/server";
import {
  exchangeGoogleAuthorizationCode,
  getGoogleOidcAttemptCookieName,
  GOOGLE_OIDC_ATTEMPT_COOKIE_NAME,
  parseGoogleOidcAttemptCookie,
  readGoogleOidcCredentials,
  readGoogleOidcMetadata,
  verifyGoogleIdToken
} from "@virki/auth/google-oidc";
import {
  completeGoogleIdentityLink,
  consumeGoogleOidcAttempt,
  resolveGoogleFederatedLoginUserId
} from "@virki/auth/google-federation";
import {
  createAuditRequestMetadata,
  getSessionByToken,
  getSessionCookieOptions,
  hashAuditIdentifier,
  hashAuditSessionReference,
  SESSION_COOKIE_NAME,
  writeAuditLog,
  writeAuditLogRequired
} from "@virki/auth";
import { startLoginCeremony, DEVICE_COOKIE_NAME, getLoginCeremonyDeviceCookieName, SECURITY_CEREMONY_TTL_MS } from "@virki/auth/security";
import { createLoginResponseAfterRequiredAudit } from "../../../../../lib/login-audit";
import { getSurface, getSurfaceBaseUrl } from "../../../../../lib/surface";
import { canSkipGoogleEmailProof, createGoogleLoginFailureUrl } from "../google-login-return-to";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const surface = getSurface(request.headers);
  if (surface !== "portal" && surface !== "local") return new NextResponse("Not found", { status: 404 });
  const baseUrl = getSurfaceBaseUrl(request.headers, request.url);
  if (!baseUrl) return new NextResponse("Service Unavailable", { status: 503, headers: { "cache-control": "no-store" } });

  const callbackUrl = new URL(request.url);
  const stateValues = callbackUrl.searchParams.getAll("state");
  const stateCookieName = stateValues.length === 1 && stateValues[0]
    ? getGoogleOidcAttemptCookieName(stateValues[0])
    : null;
  const stateCookie = stateCookieName ? readCookie(request.headers.get("cookie"), stateCookieName) : undefined;
  // Keep existing login attempts and identity-link callbacks on the shared cookie name working.
  const legacyCookie = readCookie(request.headers.get("cookie"), GOOGLE_OIDC_ATTEMPT_COOKIE_NAME);
  const attemptCookieName = stateCookie !== undefined && stateCookieName ? stateCookieName : GOOGLE_OIDC_ATTEMPT_COOKIE_NAME;
  const attemptCookie = stateCookie ?? legacyCookie;
  const material = parseGoogleOidcAttemptCookie(attemptCookie);
  const stateMatchesCookie = material !== null && stateValues.length === 1 && stateValues[0] === material.state;
  let attempt: Awaited<ReturnType<typeof consumeGoogleOidcAttempt>> | null = null;
  let redirectUrl: URL;

  try {
    if (!material || !stateMatchesCookie) throw new Error("invalid-callback");
    attempt = await consumeGoogleOidcAttempt(material);

    const providerErrors = callbackUrl.searchParams.getAll("error");
    const codes = callbackUrl.searchParams.getAll("code");
    if (providerErrors.length > 1 || codes.length > 1 || (providerErrors.length && codes.length)) throw new Error("invalid-callback");
    if (providerErrors.length === 1) throw new Error(providerErrors[0] === "access_denied" ? "cancelled" : "provider-error");
    if (codes.length !== 1 || !codes[0]) throw new Error("invalid-callback");

    const credentials = readGoogleOidcCredentials();
    if (!credentials) throw new Error("provider-unavailable");
    const metadata = await readGoogleOidcMetadata();
    const redirectUri = new URL("/api/login/google/callback", baseUrl).href;
    const { idToken } = await exchangeGoogleAuthorizationCode(credentials, metadata, {
      code: codes[0], redirectUri, codeVerifier: material.codeVerifier
    });
    const identity = await verifyGoogleIdToken(idToken, credentials.clientId, material.nonce, metadata);

    if (attempt.intent === "LINK") {
      // The attempt cookie alone can be planted by a sibling subdomain; the __Host- session cookie cannot.
      const sessionToken = readCookie(request.headers.get("cookie"), SESSION_COOKIE_NAME);
      const session = sessionToken ? await getSessionByToken(sessionToken) : null;
      if (!session || session.id !== attempt.sessionId) throw new Error("link-session-mismatch");
      await completeGoogleIdentityLink({ attemptId: attempt.id, issuer: identity.issuer, subject: identity.subject });
      redirectUrl = new URL(attempt.returnTo || "/account/security", baseUrl);
      redirectUrl.searchParams.set("status", "google-linked");
      return clearAttemptCookie(noStoreRedirect(redirectUrl), attemptCookieName);
    }

    const userId = await resolveGoogleFederatedLoginUserId({
      issuer: identity.issuer,
      subject: identity.subject,
      email: identity.email,
      emailVerified: identity.emailVerified,
      returnTo: attempt.returnTo,
      trustedClientAddress: request.headers.get("cf-connecting-ip")?.trim()
    });
    if (!userId) throw new Error("identity-not-linked");
    const ceremony = await startLoginCeremony(
      userId,
      readCookie(request.headers.get("cookie"), DEVICE_COOKIE_NAME),
      "pt-BR",
      new Date(),
      true,
      "USER",
      request.headers.get("cf-connecting-ip")?.trim(),
      "REGISTERED",
      undefined,
      () => new Date(),
      "federated",
      canSkipGoogleEmailProof(attempt.returnTo, baseUrl, process.env.VIRKI_OIDC_ADAPTER_KEY, attempt.reauth)
        ? "SKIP_IF_NO_FACTOR"
        : "REQUIRE"
    );
    if (ceremony.kind === "SESSION") {
      const projectFailure = createGoogleLoginFailureUrl(attempt.returnTo, baseUrl, process.env.VIRKI_OIDC_ADAPTER_KEY);
      const response = await createLoginResponseAfterRequiredAudit(
        () => writeAuditLogRequired({
          eventType: "AUTH_LOGIN_SUCCESS",
          result: "SUCCESS",
          actorUserId: userId,
          actorRole: "USER",
          sessionRef: hashAuditSessionReference(ceremony.session.id),
          resource: "portal",
          message: "Google identity authenticated a USER session without a configured local second factor.",
          metadata: { ...createAuditRequestMetadata(request.headers, "portal-google-login"), provider: "google" }
        }),
        () => {
          const signedIn = noStoreRedirect(new URL(attempt!.returnTo, baseUrl));
          signedIn.cookies.set(SESSION_COOKIE_NAME, ceremony.session.token, getSessionCookieOptions(ceremony.session.expiresAt));
          return signedIn;
        },
        () => projectFailure
          ? noStoreRedirect(projectFailure)
          : new NextResponse("Service Unavailable", { status: 503, headers: { "cache-control": "no-store" } })
      );
      return clearAttemptCookie(response, attemptCookieName);
    }
    const challengeDeviceCookieName = getLoginCeremonyDeviceCookieName(ceremony.ceremonyId);
    if (!challengeDeviceCookieName) throw new Error("invalid-login-ceremony");

    const auditMetadata = createAuditRequestMetadata(request.headers, "portal-google-login");
    const verifyUrl = new URL("/login/verify", baseUrl);
    verifyUrl.searchParams.set("ceremony", ceremony.ceremonyId);
    verifyUrl.searchParams.set("factor", ceremony.factor.toLowerCase());
    if (attempt.returnTo) verifyUrl.searchParams.set("returnTo", attempt.returnTo);
    if (attempt.reauth) verifyUrl.searchParams.set("reauth", "1");
    const response = await createLoginResponseAfterRequiredAudit(
      () => writeAuditLogRequired({
        eventType: "AUTH_LOGIN_SUCCESS",
        result: "INFO",
        actorUserId: userId,
        resource: "portal",
        message: "Google identity verified; Virki second-factor verification is pending.",
        metadata: { ...auditMetadata, provider: "google", ceremonyRef: hashAuditIdentifier(ceremony.ceremonyId) }
      }),
      () => {
        const pending = noStoreRedirect(verifyUrl);
        pending.cookies.set(challengeDeviceCookieName, ceremony.deviceToken, {
          httpOnly: true,
          sameSite: "lax",
          secure: process.env.NODE_ENV === "production",
          path: "/",
          maxAge: Math.ceil(SECURITY_CEREMONY_TTL_MS / 1_000)
        });
        return pending;
      },
      () => new NextResponse("Service Unavailable", { status: 503, headers: { "cache-control": "no-store" } })
    );
    return clearAttemptCookie(response, attemptCookieName);
  } catch {
    const projectFailure = attempt?.intent === "LOGIN"
      ? createGoogleLoginFailureUrl(attempt.returnTo, baseUrl, process.env.VIRKI_OIDC_ADAPTER_KEY)
      : null;
    if (attempt?.intent === "LINK") {
      redirectUrl = new URL(attempt.returnTo || "/account/security", baseUrl);
      redirectUrl.searchParams.set("error", "google-link");
    } else if (projectFailure) {
      redirectUrl = projectFailure;
    } else {
      redirectUrl = new URL("/login", baseUrl);
      redirectUrl.searchParams.set("error", "google-login");
      if (attempt?.intent === "LOGIN") {
        if (attempt.returnTo) redirectUrl.searchParams.set("returnTo", attempt.returnTo);
        if (attempt.reauth) redirectUrl.searchParams.set("reauth", "1");
      }
    }
    if (attempt) {
      try {
        await writeAuditLog({
          eventType: "AUTH_LOGIN_FAILURE",
          result: "FAILURE",
          actorUserId: attempt.intent === "LINK" ? attempt.userId ?? undefined : undefined,
          resource: attempt.intent === "LINK" ? "identity.federated" : "portal",
          message: "Google authentication could not be completed.",
          metadata: { source: "google-oidc-callback", attemptRef: hashAuditIdentifier(attempt.id) }
        });
      } catch { /* Authentication failures remain generic when audit storage is unavailable. */ }
    }
    const response = noStoreRedirect(redirectUrl);
    return stateMatchesCookie ? clearAttemptCookie(response, attemptCookieName) : response;
  }
}

function noStoreRedirect(url: URL): NextResponse {
  const response = NextResponse.redirect(url, { status: 303 });
  response.headers.set("cache-control", "no-store");
  return response;
}

function clearAttemptCookie(response: NextResponse, name: string): NextResponse {
  response.cookies.set(name, "", {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/api/login/google",
    maxAge: 0
  });
  return response;
}

function readCookie(header: string | null, name: string): string | undefined {
  if (!header) return undefined;
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator >= 0 && pair.slice(0, separator).trim() === name) return pair.slice(separator + 1).trim();
  }
  return undefined;
}
