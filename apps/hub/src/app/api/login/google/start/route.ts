import { NextResponse } from "next/server";
import {
  createGoogleAuthorizationUrl,
  createGoogleOidcAttemptMaterial,
  encodeGoogleOidcAttemptCookie,
  getGoogleOidcAttemptCookieName,
  readGoogleOidcCredentials,
  readGoogleOidcMetadata
} from "@virki/auth/google-oidc";
import { createGoogleOidcAttempt } from "@virki/auth/google-federation";
import { getSurface, getSurfaceBaseUrl, safeReturnTo } from "../../../../../lib/surface";
import { createGoogleLoginFailureUrl } from "../google-login-return-to";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const surface = getSurface(request.headers);
  if (surface !== "portal" && surface !== "local") return new NextResponse("Not found", { status: 404 });
  const baseUrl = getSurfaceBaseUrl(request.headers, request.url);
  if (!baseUrl) return new NextResponse("Service Unavailable", { status: 503, headers: { "cache-control": "no-store" } });
  const requested = new URL(request.url).searchParams;
  const validatedReturnTo = safeReturnTo(requested.get("returnTo"), "portal", undefined);
  const returnTo = validatedReturnTo ?? "/";
  const reauth = requested.get("reauth") === "1";
  const loginUrl = new URL("/login", baseUrl);
  if (validatedReturnTo) loginUrl.searchParams.set("returnTo", validatedReturnTo);
  if (reauth) loginUrl.searchParams.set("reauth", "1");
  const credentials = readGoogleOidcCredentials();
  if (!credentials) {
    const projectFailure = createGoogleLoginFailureUrl(returnTo, baseUrl, process.env.VIRKI_OIDC_ADAPTER_KEY);
    if (projectFailure) return noStoreRedirect(projectFailure);
    loginUrl.searchParams.set("error", "google-unavailable");
    return noStoreRedirect(loginUrl);
  }

  try {
    const material = createGoogleOidcAttemptMaterial();
    const attemptCookieName = getGoogleOidcAttemptCookieName(material.state);
    if (!attemptCookieName) throw new Error("Google OIDC attempt state is invalid.");
    const metadata = await readGoogleOidcMetadata();
    await createGoogleOidcAttempt({
      material,
      intent: "LOGIN",
      returnTo,
      reauth,
      trustedClientAddress: request.headers.get("cf-connecting-ip")?.trim(),
      now: new Date()
    });
    const redirectUri = new URL("/api/login/google/callback", baseUrl).href;
    const authorization = createGoogleAuthorizationUrl(credentials, metadata, { ...material, redirectUri });
    const response = noStoreRedirect(authorization);
    response.cookies.set(attemptCookieName, encodeGoogleOidcAttemptCookie(material), {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/api/login/google",
      maxAge: 10 * 60
    });
    return response;
  } catch {
    const projectFailure = createGoogleLoginFailureUrl(returnTo, baseUrl, process.env.VIRKI_OIDC_ADAPTER_KEY);
    if (projectFailure) return noStoreRedirect(projectFailure);
    loginUrl.searchParams.set("error", "google-unavailable");
    return noStoreRedirect(loginUrl);
  }
}

function noStoreRedirect(url: URL): NextResponse {
  const response = NextResponse.redirect(url, { status: 303 });
  response.headers.set("cache-control", "no-store");
  return response;
}
