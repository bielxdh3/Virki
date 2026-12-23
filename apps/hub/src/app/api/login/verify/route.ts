import { NextResponse } from "next/server";
import { CSRF_FORM_FIELD_NAME, validateCsrfToken } from "@virki/auth/csrf";
import { createAuditRequestMetadata, hashAuditSessionReference, hashAuditIdentifier, writeAuditLogRequired } from "@virki/auth";
import { DEVICE_COOKIE_NAME, getLoginCeremonyDeviceCookieName, verifyLoginBackupCode, verifyLoginEmailCode, verifyLoginRecoveryCode, verifyLoginTotpCode } from "@virki/auth/security";
import { isCloudflareAccessAllowed, validateHubCloudflareAccess } from "../../../../lib/cloudflare-access";
import { getSurface, getSurfaceBaseUrl, hasSameOrigin, safeReturnTo } from "../../../../lib/surface";
import { createLoginResponseAfterRequiredAudit, createVerifiedLoginAudit, type LoginSurface, type LoginVerificationFactor } from "../../../../lib/login-audit";
import { getLoginRedirectPath } from "../../../../lib/login-redirect";
import { SESSION_COOKIE_NAME, getSessionCookieOptions } from "@virki/auth";
import { readBoundedFormData } from "../../../../lib/request-form";
import { recordSecurityDenial, writeLoginVerificationFailureAudit } from "../../../../lib/audit-denial";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const surface = getSurface(request.headers);
  if (surface === "unknown") return new NextResponse("Not found", { status: 404 });
  if (surface === "hub" && !isCloudflareAccessAllowed(await validateHubCloudflareAccess(request.headers, "admin-login-verification-api"))) return new NextResponse("Forbidden", { status: 403 });
  if (!hasSameOrigin(request.headers)) { await recordSecurityDenial(request.headers, "login-verification-origin", "csrf"); return new NextResponse("Forbidden", { status: 403 }); }
  const formData = await readBoundedFormData(request);
  if (!formData) return new NextResponse("Bad Request", { status: 400 });
  if (!validateCsrfToken(read(formData, CSRF_FORM_FIELD_NAME), { scope: "login-verification" }).valid) { await recordSecurityDenial(request.headers, "login-verification-csrf", "csrf"); return new NextResponse("Forbidden", { status: 403 }); }
  const reauth = read(formData, "reauth") === "1";
  const ceremony = read(formData, "ceremony");
  const factor = read(formData, "factor").toLowerCase();
  const requiredRole = surface === "hub" ? "ADMIN" : surface === "portal" ? "USER" : undefined;
  const code = read(formData, "code");
  const returnTo = safeReturnTo(read(formData, "returnTo"), surface);
  const challengeDeviceCookieName = getLoginCeremonyDeviceCookieName(ceremony);
  const challengeDeviceToken = challengeDeviceCookieName ? readCookie(request.headers.get("cookie"), challengeDeviceCookieName) : undefined;
  const usedChallengeDeviceCookieName = challengeDeviceToken === undefined ? null : challengeDeviceCookieName;
  const deviceToken = challengeDeviceToken ?? readCookie(request.headers.get("cookie"), DEVICE_COOKIE_NAME);
  if (!deviceToken) return new NextResponse("Forbidden", { status: 403 });
  const baseUrl = getSurfaceBaseUrl(request.headers, request.url);
  if (!baseUrl) return new NextResponse("Service Unavailable", { status: 503, headers: { "cache-control": "no-store" } });
  const auditMetadata = createAuditRequestMetadata(request.headers, `${surface}-login-verification`);
  const errorUrl = new URL("/login/verify", baseUrl);
  errorUrl.searchParams.set("ceremony", ceremony);
  errorUrl.searchParams.set("factor", factor);
  if (read(formData, "flow") === "recovery") errorUrl.searchParams.set("flow", "recovery");
  if (returnTo) errorUrl.searchParams.set("returnTo", returnTo);
  if (reauth) errorUrl.searchParams.set("reauth", "1");
  errorUrl.searchParams.set("error", "1");
  try {
    if (factor === "email") {
      const result = await verifyLoginEmailCode(ceremony, code, deviceToken, () => new Date(), requiredRole);
      if (result.requiresTotp) {
        const totpUrl = new URL("/login/verify", baseUrl);
        totpUrl.searchParams.set("ceremony", ceremony);
        const nextFactor = read(formData, "flow") === "recovery" ? "recovery" : "totp";
        totpUrl.searchParams.set("factor", nextFactor);
        if (nextFactor === "recovery") totpUrl.searchParams.set("flow", "recovery");
        if (returnTo) totpUrl.searchParams.set("returnTo", returnTo);
        if (reauth) totpUrl.searchParams.set("reauth", "1");
        return NextResponse.redirect(totpUrl, { status: 303 });
      }
      if (!result.session) throw new Error("missing-session");
      if (result.adminMfaEnrollmentRequired) {
        return sessionResponse(result.session, baseUrl, null, surface, "email", auditMetadata, deviceToken, usedChallengeDeviceCookieName, "/account/security?adminEnrollment=1");
      }
      return sessionResponse(result.session, baseUrl, returnTo, surface, "email", auditMetadata, deviceToken, usedChallengeDeviceCookieName);
    }
    if (factor === "totp") {
      return sessionResponse(await verifyLoginTotpCode(ceremony, code, deviceToken, () => new Date(), requiredRole), baseUrl, returnTo, surface, "totp", auditMetadata, deviceToken, usedChallengeDeviceCookieName);
    }
    if (factor === "backup") {
      return sessionResponse(await verifyLoginBackupCode(ceremony, code, deviceToken, new Date(), requiredRole, request.headers.get("cf-connecting-ip")?.trim()), baseUrl, returnTo, surface, "backup", auditMetadata, deviceToken, usedChallengeDeviceCookieName);
    }
    if (factor === "recovery") {
      const result = await verifyLoginRecoveryCode(ceremony, code, deviceToken, () => new Date(), requiredRole, request.headers.get("cf-connecting-ip")?.trim());
      if (result.kind === "EMAIL_REQUIRED") {
        const emailUrl = new URL("/login/verify", baseUrl);
        emailUrl.searchParams.set("ceremony", ceremony);
        emailUrl.searchParams.set("factor", "email");
        emailUrl.searchParams.set("flow", "recovery");
        if (returnTo) emailUrl.searchParams.set("returnTo", returnTo);
        if (reauth) emailUrl.searchParams.set("reauth", "1");
        return NextResponse.redirect(emailUrl, { status: 303 });
      }
      return sessionResponse(result.session, baseUrl, returnTo, surface, "recovery", auditMetadata, deviceToken, usedChallengeDeviceCookieName, "/account/security?recovered=totp");
    }
  } catch {
    await writeLoginVerificationFailureAudit(request.headers, readCookie(request.headers.get("cookie"), SESSION_COOKIE_NAME), {
      eventType: "AUTH_LOGIN_FAILURE", result: "FAILURE", resource: surface,
      message: "Security verification failed.", metadata: { ...auditMetadata, ceremonyRef: hashAuditIdentifier(ceremony) }
    });
  }
  return NextResponse.redirect(errorUrl, { status: 303 });
}

async function sessionResponse(
  session: { id: string; userId: string; token: string; expiresAt: Date },
  baseUrl: URL,
  returnTo: string | null,
  surface: LoginSurface,
  factor: LoginVerificationFactor,
  requestMetadata: ReturnType<typeof createAuditRequestMetadata>,
  deviceToken: string,
  challengeDeviceCookieName: string | null,
  recoveredFallback?: string
) {
  return createLoginResponseAfterRequiredAudit(
    () => writeAuditLogRequired({ ...createVerifiedLoginAudit(session.userId, surface, factor, requestMetadata), sessionRef: hashAuditSessionReference(session.id), actorRole: surface === "hub" ? "ADMIN" : surface === "portal" ? "USER" : undefined }),
    () => {
      const response = NextResponse.redirect(new URL(getLoginRedirectPath(returnTo, recoveredFallback, surface === "hub" ? "/admin/accounts" : "/"), baseUrl), { status: 303 });
      response.cookies.set(SESSION_COOKIE_NAME, session.token, getSessionCookieOptions(session.expiresAt));
      response.cookies.set(DEVICE_COOKIE_NAME, deviceToken, {
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        path: "/",
        maxAge: 180 * 24 * 60 * 60
      });
      if (challengeDeviceCookieName) {
        response.cookies.set(challengeDeviceCookieName, "", {
          httpOnly: true,
          sameSite: "lax",
          secure: process.env.NODE_ENV === "production",
          path: "/",
          maxAge: 0
        });
      }
      return response;
    },
    auditUnavailableResponse
  );
}

function auditUnavailableResponse() {
  return new NextResponse("Service Unavailable", { status: 503, headers: { "cache-control": "no-store" } });
}

function read(formData: FormData, key: string): string {
  const value = formData.get(key);
  return typeof value === "string" ? value.trim() : "";
}

function readCookie(header: string | null, name: string): string | undefined {
  if (!header) return undefined;
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator >= 0 && pair.slice(0, separator).trim() === name) return pair.slice(separator + 1).trim();
  }
  return undefined;
}
