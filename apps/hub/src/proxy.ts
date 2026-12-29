import { NextResponse, type NextRequest } from "next/server";
import { SESSION_COOKIE_NAME } from "@virki/auth/constants";
import { validateCloudflareAccessJwt } from "@virki/auth/cloudflare-access";
import { isNativeHubPerimeterEnabled } from "./lib/hub-perimeter";
import { writeHubAccessDenialAudit } from "./lib/access-denial-audit";
import { createHubRenderProof, HUB_RENDER_PROVENANCE_HEADER, verifyHubRenderProof } from "./lib/hub-render-provenance";
import { configuredSurfaceHostname, getSurface, getSurfaceBaseUrl, hasSameOrigin, safeReturnTo, TRUSTED_REQUEST_PATH_HEADER } from "./lib/surface";

const PROTECTED_CACHE_CONTROL = "private, no-store, max-age=0, must-revalidate";
const PUBLIC_ROUTES = new Set([
  "/login",
  "/api/login",
  "/login/verify",
  "/api/login/factor",
  "/api/login/verify",
  "/api/login/google/start",
  "/api/login/google/callback",
  "/api/passkeys",
  "/api/logout",
  "/api/health",
  "/recover",
  "/recover/open",
  // Recovery can revoke all sessions. These mailbox-owner actions retain their
  // own token, scoped CSRF, same-origin and rate-limit checks.
  "/recover/email-change/cancel",
  "/recover/email-change/complete"
]);
const USER_ONLY_GOOGLE_ROUTES = new Set(["/api/login/google/start", "/api/login/google/callback"]);
const OIDC_ROOT_ROUTES = new Set([
  "/auth",
  "/token",
  "/jwks",
  "/session/end",
  "/me",
  "/token/revocation",
]);
// Only explicitly shipped public assets bypass the session gate. A suffix-only
// exception could turn a future /admin/report.txt or /account/export.js into
// an unauthenticated route merely because its name resembles a static file.
// Next App Router also serves app/icon.svg as public /icon.svg metadata.
// Keep each exception exact: /admin/icon.svg and other extension-shaped
// account resources must still require their normal authorization boundary.
const PUBLIC_ASSET_PATHS = new Set(["/hub-mark.svg", "/icon.svg"]);

/**
 * Per-request nonce CSP (https://nextjs.org/docs/app/guides/content-security-policy).
 * `form-action` is omitted for the portal login/verify pages: those forms post to same-origin routes that 303 to
 * `/auth/<uid>`, which the issuer 303s to the external relying-party redirect URI, and Chromium enforces
 * `form-action` on every redirect hop of a form submission.
 */
export function buildContentSecurityPolicy(nonce: string, env: Readonly<Record<string, string | undefined>>, options: { allowExternalFormRedirect?: boolean } = {}): string {
  const directives = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${env.NODE_ENV === "development" ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'"
  ];
  if (!options.allowExternalFormRedirect) directives.push("form-action 'self'");
  directives.push("frame-ancestors 'none'");
  if (env.NODE_ENV === "production") directives.push("upgrade-insecure-requests");
  return directives.join("; ");
}

function createNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export async function proxy(request: NextRequest) {
  return evaluateProxyRequest(request, process.env);
}

export async function evaluateProxyRequest(request: NextRequest, env: Readonly<Record<string, string | undefined>>) {
  const nonce = createNonce();
  const auditRequestId = crypto.randomUUID();
  const surface = getSurface(request.headers, env);
  const pathname = normalizePath(request.nextUrl.pathname);
  const csp = buildContentSecurityPolicy(nonce, env, { allowExternalFormRedirect: surface === "portal" && (pathname === "/login" || pathname === "/login/verify") });
  const withCsp = <T extends NextResponse>(response: T): T => {
    response.headers.set("Content-Security-Policy", csp);
    response.headers.set("x-virki-request-id", auditRequestId);
    return response;
  };
  // Never trust client-supplied internal headers; only values set below reach the app.
  const forwardedHeaders = new Headers(request.headers);
  forwardedHeaders.delete(TRUSTED_REQUEST_PATH_HEADER);
  forwardedHeaders.delete("x-nonce");
  forwardedHeaders.delete("x-virki-audit-request-id");
  forwardedHeaders.set("x-virki-audit-request-id", auditRequestId);
  forwardedHeaders.delete("x-virki-audit-route");
  forwardedHeaders.delete("x-virki-audit-method");
  if (env.NODE_ENV === "production") {
    if (surface === "hub" || surface === "portal") forwardedHeaders.set("x-forwarded-proto", "https");
    else forwardedHeaders.delete("x-forwarded-proto");
  }
  const sessionToken = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const receivedProof = request.headers.get(HUB_RENDER_PROVENANCE_HEADER);
  const validInternalHubRsc = surface === "local" &&
    /^\/admin(?:\/|$)/u.test(pathname) &&
    verifyHubRenderProof(receivedProof, sessionToken, env as NodeJS.ProcessEnv);
  // x-forwarded-host must be bound to the verified ingress Host rather than a
  // caller-supplied value, except when a prior Hub ingress has signed the
  // session-bound internal RSC context.
  const ingressHost = request.headers.get("host");
  if (validInternalHubRsc) {
    const hubHostname = configuredSurfaceHostname("hub", env);
    if (!hubHostname) throw new Error("VIRKI_HUB_HOSTNAME is invalid.");
    forwardedHeaders.set("x-forwarded-host", hubHostname);
  } else if (ingressHost) forwardedHeaders.set("x-forwarded-host", ingressHost);
  else forwardedHeaders.delete("x-forwarded-host");
  forwardedHeaders.delete(HUB_RENDER_PROVENANCE_HEADER);
  if (validInternalHubRsc) forwardedHeaders.set(HUB_RENDER_PROVENANCE_HEADER, receivedProof!);
  else if (surface === "hub" && sessionToken) {
    const proof = createHubRenderProof(sessionToken, env as NodeJS.ProcessEnv);
    if (proof) forwardedHeaders.set(HUB_RENDER_PROVENANCE_HEADER, proof);
  }
  if (/^\/(?:|login(?:\/verify)?|api\/(?:passkeys|login(?:\/(?:verify|factor|google\/(?:start|callback)))?|logout|account\/security\/google\/start)|admin(?:\/(?:accounts|access|security|audit(?:\/export)?|connections))?|account\/security|recover(?:\/open)?)$/u.test(pathname)) forwardedHeaders.set("x-virki-audit-route", pathname);
  forwardedHeaders.set("x-virki-audit-method", request.method);
  forwardedHeaders.set("x-nonce", nonce);
  forwardedHeaders.set("Content-Security-Policy", csp);

  if (surface === "unknown") return withCsp(new NextResponse("Not found", { status: 404, headers: { "Cache-Control": "no-store" } }));
  // Loopback/Compose host names never pass through Cloudflare Access; in production they only serve the health probe.
  if (surface === "local" && env.NODE_ENV === "production" && pathname !== "/api/health" && !validInternalHubRsc) return withCsp(new NextResponse("Not found", { status: 404, headers: { "Cache-Control": "no-store" } }));

  // The native perimeter only takes effect with an explicit exact opt-in.
  // Never forward a caller-supplied Access assertion as if it were an identity proof in native mode.
  if (surface === "hub" && isNativeHubPerimeterEnabled(env)) {
    forwardedHeaders.delete("cf-access-jwt-assertion");
  }
  if (surface === "hub" && pathname !== "/api/health" && !isNativeHubPerimeterEnabled(env)) {
    const access = await validateCloudflareAccessJwt(request.headers, env as NodeJS.ProcessEnv);
    if (!access.allowed) {
      await writeHubAccessDenialAudit({ eventType: access.status === "missing" ? "ACCESS_JWT_MISSING" : "ACCESS_JWT_INVALID", result: "DENIED", reason: "cloudflare", resource: "hub", metadata: { requestId: auditRequestId, source: "hub-ingress", accessJwtStatus: access.status } });
      const headers = new Headers({ "Cache-Control": "no-store" });
      if (env.NODE_ENV === "development" && env.VIRKI_E2E_ACCESS_DIAGNOSTICS === "true" && access.reason) {
        headers.set("x-virki-e2e-access-reason", access.reason);
        const kid = readE2eAccessKeyId(request.headers.get("cf-access-jwt-assertion"));
        if (kid) headers.set("x-virki-e2e-access-kid", kid);
      }
      return withCsp(new NextResponse("Forbidden", { status: 403, headers }));
    }
  }

  // Reject malformed/cross-origin HTML POSTs before Next Server Actions can
  // return HTTP 500. Recovery actions retain their scoped CSRF check after
  // ingress; login-page forms submit through the separate /api/login routes.
  if (request.method === "POST" &&
      (pathname === "/recover" || pathname === "/recover/email-change/cancel" || pathname === "/recover/email-change/complete" || pathname === "/login" || pathname === "/login/verify") &&
      !hasSameOrigin(request.headers)) {
    return withCsp(new NextResponse("Forbidden", { status: 403, headers: { "Cache-Control": "no-store" } }));
  }

  if (isPublicPath(pathname, surface)) {
    const response = NextResponse.next({ request: { headers: forwardedHeaders } });
    // Issuer-proxied OIDC paths are answered by the issuer, which sets its own (single) Content-Security-Policy.
    if (!isIssuerProxiedPath(pathname, surface)) {
      response.headers.set("Content-Security-Policy", csp);
      if (PUBLIC_ROUTES.has(pathname) && pathname !== "/api/health") {
        response.headers.set("x-virki-request-id", auditRequestId);
        response.headers.set("Cache-Control", PROTECTED_CACHE_CONTROL);
      }
    }
    return response;
  }

  if (!request.cookies.get(SESSION_COOKIE_NAME)?.value) {
    const requestedPath = safeReturnTo(`${pathname}${request.nextUrl.search}`, surface);
    const destination = loginUrl(request, surface, env, requestedPath);
    if (!destination) return withCsp(new NextResponse("Service Unavailable", { status: 503, headers: { "Cache-Control": "no-store" } }));
    const response = withCsp(NextResponse.redirect(destination));
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  forwardedHeaders.set(TRUSTED_REQUEST_PATH_HEADER, `${pathname}${request.nextUrl.search}`.slice(0, 2048));
  const response = withCsp(NextResponse.next({ request: { headers: forwardedHeaders } }));
  response.headers.set("Cache-Control", PROTECTED_CACHE_CONTROL);
  return response;
}

function readE2eAccessKeyId(token: string | null): string | undefined {
  const encodedHeader = token?.split(".", 1)[0];
  if (!encodedHeader) return undefined;
  try {
    const base64 = encodedHeader.replace(/-/gu, "+").replace(/_/gu, "/").padEnd(Math.ceil(encodedHeader.length / 4) * 4, "=");
    const header: unknown = JSON.parse(atob(base64));
    if (!header || typeof header !== "object" || !("kid" in header) || typeof header.kid !== "string" || !/^[A-Za-z0-9._-]{1,64}$/u.test(header.kid)) return undefined;
    return header.kid;
  } catch {
    return undefined;
  }
}

function loginUrl(request: NextRequest, surface: "hub" | "portal" | "local", env: Readonly<Record<string, string | undefined>>, returnTo: string | null) {
  const base = getSurfaceBaseUrl(request.headers, request.url, env);
  if (!base) return null;
  base.pathname = "/login";
  base.search = "";
  base.hash = "";
  if (returnTo) base.searchParams.set("returnTo", returnTo);
  return base;
}

function isPublicPath(pathname: string, surface: "hub" | "portal" | "local"): boolean {
  if (surface === "hub" && USER_ONLY_GOOGLE_ROUTES.has(pathname)) return false;
  if (
    PUBLIC_ROUTES.has(pathname) ||
    pathname.startsWith("/_next/") ||
    PUBLIC_ASSET_PATHS.has(pathname)
  ) return true;
  if (surface !== "hub" && (pathname.startsWith("/.well-known/") || pathname.startsWith("/interaction/"))) return true;
  if (surface !== "hub" && pathname.startsWith("/resume/")) return true;
  if (surface !== "hub" && pathname.startsWith("/session/end/")) return true;
  if (surface !== "hub" && /^\/auth\/[A-Za-z0-9_-]{8,160}$/u.test(pathname)) return true;
  return surface !== "hub" && OIDC_ROOT_ROUTES.has(pathname);
}

function isIssuerProxiedPath(pathname: string, surface: "hub" | "portal" | "local"): boolean {
  if (surface !== "portal") return false;
  return pathname.startsWith("/.well-known/") || pathname.startsWith("/interaction/") || pathname.startsWith("/resume/") || pathname.startsWith("/auth/") || pathname.startsWith("/session/end/") || OIDC_ROOT_ROUTES.has(pathname);
}

function normalizePath(pathname: string): string {
  return pathname.length > 1 && pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
}

export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
