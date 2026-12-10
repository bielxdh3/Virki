import { cache } from "react";
import { headers } from "next/headers";
import { forbidden, redirect } from "next/navigation";
import { getCurrentSession } from "./auth";
import { isCloudflareAccessAllowed, validateHubCloudflareAccess } from "./cloudflare-access";
import { getSurface, trustedReturnTo, TRUSTED_REQUEST_PATH_HEADER } from "./surface";
import { isAdminMfaEnrollmentSession, isAdminPageRequestAllowed, isAdminRole } from "./admin-policy";
import { adminMfaReady } from "./admin-mfa-state";
import { HUB_RENDER_PROVENANCE_HEADER, verifyHubRenderProof } from "./hub-render-provenance";
import { SESSION_COOKIE_NAME } from "@virki/auth/constants";
import { cookies } from "next/headers";
import { recordSecurityDenial } from "./audit-denial";

type AdminSession = NonNullable<Awaited<ReturnType<typeof getCurrentSession>>>;

// Layouts are skipped on partial (RSC) renders, so every admin page must run this
// itself before reading data. cache() keeps one Access audit row per request when
// the layout and the page both call it during a full render.
export const requireAdminPage = cache(async (): Promise<AdminSession> => {
  const requestHeaders = await headers();
  const surface = getSurface(requestHeaders);
  const accessValid = isCloudflareAccessAllowed(await validateHubCloudflareAccess(requestHeaders, "admin-page"));
  const forwardedHost = requestHeaders.get("x-forwarded-host");
  const trustedPath = requestHeaders.get(TRUSTED_REQUEST_PATH_HEADER);
  const trustedInternalHubRsc = surface === "local" &&
    /^\/admin(?:\/|\?|$)/u.test(trustedPath ?? "") &&
    getSurface({ get: (header) => header.toLowerCase() === "host" ? forwardedHost : null }) === "hub" &&
    verifyHubRenderProof(requestHeaders.get(HUB_RENDER_PROVENANCE_HEADER), (await cookies()).get(SESSION_COOKIE_NAME)?.value);
  if (!isAdminPageRequestAllowed(surface, accessValid, trustedInternalHubRsc)) forbidden();
  const session = await getCurrentSession();
  if (!session) {
    const returnTo = trustedReturnTo(requestHeaders, surface) ?? "/admin/accounts";
    redirect(`/login?returnTo=${encodeURIComponent(returnTo)}`);
  }
  if (!isAdminRole(session.user.role)) { await recordSecurityDenial(requestHeaders, "admin-page", "role", session); forbidden(); }
  if (!await adminMfaReady(session.user.id, session.authenticationMethods) || isAdminMfaEnrollmentSession(session.authenticationMethods)) {
    redirect("/account/security?adminEnrollment=1");
  }
  return session;
});
