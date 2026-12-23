import { NextResponse } from "next/server";
import { getSessionByToken, SESSION_COOKIE_NAME } from "@virki/auth";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { expectedPasskeyRP, passkeysEnabledForRequest } from "@virki/auth/passkeys";
import { unlinkGoogleIdentity } from "@virki/auth/google-federation";
import { getSurface, getSurfaceBaseUrl, hasSameOrigin } from "../../../../../../lib/surface";
import { readBoundedFormData } from "../../../../../../lib/request-form";
import { validateSessionCsrfTokenFor } from "../../../../../../lib/session-csrf";
import { recordSecurityDenial } from "../../../../../../lib/audit-denial";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const surface = getSurface(request.headers);
  if (surface !== "portal" && surface !== "local") return new NextResponse("Not found", { status: 404 });
  if (!hasSameOrigin(request.headers)) {
    await recordSecurityDenial(request.headers, "google-identity-unlink", "csrf");
    return new NextResponse("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });
  }
  const formData = await readBoundedFormData(request);
  if (!formData) return new NextResponse("Bad Request", { status: 400, headers: { "cache-control": "no-store" } });
  const sessionToken = readCookie(request.headers.get("cookie"), SESSION_COOKIE_NAME);
  if (!validateSessionCsrfTokenFor(sessionToken, read(formData, CSRF_FORM_FIELD_NAME), "account-security")) {
    await recordSecurityDenial(request.headers, "google-identity-unlink", "csrf");
    return new NextResponse("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });
  }

  const session = sessionToken ? await getSessionByToken(sessionToken) : null;
  const baseUrl = getSurfaceBaseUrl(request.headers, request.url);
  if (!session || session.user.role !== "USER" || !baseUrl) return new NextResponse("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });
  if (read(formData, "confirmed") !== "yes") {
    await recordSecurityDenial(request.headers, "google-identity-unlink", "rejected", session);
    return noStoreRedirect(new URL("/account/security?error=google-unlink", baseUrl));
  }

  try {
    const host = new URL(baseUrl).hostname;
    const passkeyRpId = passkeysEnabledForRequest(surface, host, process.env, "USER")
      ? expectedPasskeyRP(process.env, host, "USER").rpID
      : null;
    await unlinkGoogleIdentity({ userId: session.user.id, sessionId: session.id, passkeyRpId });
  } catch {
    await recordSecurityDenial(request.headers, "google-identity-unlink", "rejected", session);
    return noStoreRedirect(new URL("/account/security?error=google-unlink", baseUrl));
  }

  return noStoreRedirect(new URL("/account/security?status=google-unlinked", baseUrl));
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
