import { getAdministrativeCredentialState, listActiveSecurityElevations } from "@virki/auth/administration";
import { listPendingAccountRecoveries } from "@virki/auth/security";
import { createSessionCsrfToken } from "../../../lib/session-csrf";
import { prisma } from "@virki/database";
import { headers } from "next/headers";
import { listUserPasskeys, passkeysEnabledForRequest } from "@virki/auth/passkeys";
import { requireAdminPage } from "../../../lib/admin-page";
import { getSurface, requestHost } from "../../../lib/surface";
import { AdminSecurityWorkspace } from "./security-controls";

export const dynamic = "force-dynamic";

export default async function SecurityPage({ searchParams }: { searchParams: Promise<{ status?: string; error?: string; task?: string }> }) {
  const session = await requireAdminPage();
  const params = await searchParams;
  const requestHeaders = await headers();
  const host = requestHost(requestHeaders);
  const adminPasskeysEnabled = passkeysEnabledForRequest(getSurface(requestHeaders), host, process.env, "ADMIN");
  const [credential, activeElevations, recoveryRequests, csrf, adminPasskeys, factor] = await Promise.all([
    getAdministrativeCredentialState(session.user.id),
    listActiveSecurityElevations(session.user, session.id),
    listPendingAccountRecoveries(session.user),
    createSessionCsrfToken("admin-security"),
    adminPasskeysEnabled ? listUserPasskeys(session.user.id, "ADMIN", host) : Promise.resolve([]),
    prisma.user.findUnique({ where: { id: session.user.id }, select: { emailVerifiedAt: true, secondFactorMethod: true, totpFactor: { select: { status: true, confirmedAt: true } } } })
  ]);
  const credentialReady = credential?.status === "ACTIVE";
  const totpActive = factor?.secondFactorMethod === "TOTP" && factor.totpFactor?.status === "ACTIVE" && Boolean(factor.totpFactor.confirmedAt);
  const initialTask = params.task === "passkeys" && adminPasskeysEnabled ? "passkeys" : "access";
  return <main className="admin-main" id="admin-content" tabIndex={-1}>
    <header className="page-header"><h1>Segurança</h1></header>
    {params.error ? <p className="form-error" role="alert">A ação não foi concluída. Tente novamente.</p> : null}
    <AdminSecurityWorkspace
      csrf={csrf}
      credentialReady={credentialReady}
      totpActive={totpActive}
      emailVerified={Boolean(factor?.emailVerifiedAt)}
      adminPasskeysEnabled={adminPasskeysEnabled}
      hasAdminPasskey={adminPasskeys.length > 0}
      initialTask={initialTask}
      passkeys={adminPasskeys.map(({ createdAt, lastUsedAt, ...item }) => ({ ...item, createdAt: createdAt.toISOString(), lastUsedAt: lastUsedAt?.toISOString() ?? null }))}
      active={activeElevations.map((item) => ({ ...item, expiresAt: item.expiresAt.toISOString() }))}
      recoveryRequests={recoveryRequests}
    />
  </main>;
}
