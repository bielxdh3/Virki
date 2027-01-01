import { NextResponse } from "next/server";
import { getSessionByToken, SESSION_COOKIE_NAME } from "@virki/auth";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import {
  createGoogleAuthorizationUrl,
  createGoogleOidcAttemptMaterial,
  encodeGoogleOidcAttemptCookie,
  getGoogleOidcAttemptCookieName,
  getGoogleOidcAttemptCookieOptions,
  readGoogleOidcCredentials,
  readGoogleOidcMetadata
} from "@virki/auth/google-oidc";
import { createGoogleOidcAttempt } from "@virki/auth/google-federation";
import { getSurface, getSurfaceBaseUrl, hasSameOrigin } from "../../../../../../lib/surface";
import { readBoundedFormData } from "../../../../../../lib/request-form";
import { validateSessionCsrfTokenFor } from "../../../../../../lib/session-csrf";
import { recordSecurityDenial } from "../../../../../../lib/audit-denial";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const surface = getSurface(request.headers);
  if (surface !== "portal" && surface !== "local") return new NextResponse("Not found", { status: 404 });
  if (!hasSameOrigin(request.headers)) {
    await recordSecurityDenial(request.headers, "google-identity-link", "csrf");
    return new NextResponse("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });
  }
  const formData = await readBoundedFormData(request);
  if (!formData) return new NextResponse("Bad Request", { status: 400, headers: { "cache-control": "no-store" } });
  const sessionToken = readCookie(request.headers.get("cookie"), SESSION_COOKIE_NAME);
  const csrf = read(formData, CSRF_FORM_FIELD_NAME);
  if (!validateSessionCsrfTokenFor(sessionToken, csrf, "account-security")) {
    await recordSecurityDenial(request.headers, "google-identity-link", "csrf");
    return new NextResponse("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });
  }
  const session = sessionToken ? await getSessionByToken(sessionToken) : null;
  const baseUrl = getSurfaceBaseUrl(request.headers, request.url);
  if (!session || session.user.role !== "USER" || !baseUrl) return new NextResponse("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });

  const returnTo = "/account/security";
  const credentials = readGoogleOidcCredentials();
  if (!credentials) return noStoreRedirect(new URL("/account/security?error=google-link", baseUrl));
  try {
    const material = createGoogleOidcAttemptMaterial();
    const attemptCookieName = getGoogleOidcAttemptCookieName(material.state);
    if (!attemptCookieName) throw new Error("Google OIDC attempt state is invalid.");
    const metadata = await readGoogleOidcMetadata();
    await createGoogleOidcAttempt({
      material,
      intent: "LINK",
      userId: session.user.id,
      sessionId: session.id,
      returnTo,
      trustedClientAddress: request.headers.get("cf-connecting-ip")?.trim()
    });
    const redirectUri = new URL("/api/login/google/callback", baseUrl).href;
    const authorization = createGoogleAuthorizationUrl(credentials, metadata, { ...material, redirectUri });
    const response = noStoreRedirect(authorization);
    response.cookies.set(attemptCookieName, encodeGoogleOidcAttemptCookie(material), getGoogleOidcAttemptCookieOptions(10 * 60));
    return response;
  } catch {
    return noStoreRedirect(new URL("/account/security?error=google-link", baseUrl));
  }
}

function noStoreRedirect(url: URL): NextResponse {
  const response = NextResponse.redirect(url, { status: 303 });
  response.headers.set("cache-control", "no-store");
  return response;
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
