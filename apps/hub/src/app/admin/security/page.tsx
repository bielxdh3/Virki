import { getAdministrativeCredentialState, listActiveSecurityElevations } from "@virki/auth/administration";
import { listPendingAccountRecoveries } from "@virki/auth/security";
import { createSessionCsrfToken } from "../../../lib/session-csrf";
import { prisma } from "@virki/database";
import { headers } from "next/headers";
import { listUserPasskeys, passkeysEnabledForRequest } from "@virki/auth/passkeys";
import { requireAdminPage } from "../../../lib/admin-page";
import { isNativeHubPerimeterEnabled } from "../../../lib/hub-perimeter";
import { getSurface, requestHost } from "../../../lib/surface";
import { AdminSecurityWorkspace } from "./security-controls";

export const dynamic = "force-dynamic";

export default async function SecurityPage({ searchParams }: { searchParams: Promise<{ status?: string; error?: string }> }) {
  const session = await requireAdminPage();
  const params = await searchParams;
  const requestHeaders = await headers();
  const host = requestHost(requestHeaders);
  const adminPasskeysEnabled = passkeysEnabledForRequest(getSurface(requestHeaders), host, process.env, "ADMIN");
  const [credential, activeElevations, recoveryRequests, csrf, activeSessions, adminPasskeys, factor] = await Promise.all([
    getAdministrativeCredentialState(session.user.id),
    listActiveSecurityElevations(session.user, session.id),
    listPendingAccountRecoveries(session.user),
    createSessionCsrfToken("admin-security"),
    prisma.session.count({ where: { userId: session.user.id, revokedAt: null, expiresAt: { gt: new Date() } } }),
    adminPasskeysEnabled ? listUserPasskeys(session.user.id, "ADMIN", host) : Promise.resolve([]),
    prisma.user.findUnique({ where: { id: session.user.id }, select: { emailVerifiedAt: true, secondFactorMethod: true, totpFactor: { select: { status: true, confirmedAt: true } } } })
  ]);
  const credentialReady = credential?.status === "ACTIVE";
  const totpActive = factor?.secondFactorMethod === "TOTP" && factor.totpFactor?.status === "ACTIVE" && Boolean(factor.totpFactor.confirmedAt);
  return <main className="admin-main" id="admin-content" tabIndex={-1}>
    <header className="page-header"><div><p className="eyebrow">Administração</p><h1>Segurança</h1><p>Escolha o que quer fazer. Só aparece o necessário para isso.</p></div></header>
    {params.status === "credential" && credentialReady ? <p className="form-success" role="status">Senha de administrador configurada.</p> : null}
    {params.status === "revoked" ? <p className="form-success" role="status">Acesso encerrado.</p> : null}
    {params.error ? <p className="form-error" role="alert">A ação não foi concluída. Tente novamente.</p> : null}
    <AdminSecurityWorkspace
      csrf={csrf}
      credentialReady={credentialReady}
      totpActive={totpActive}
      emailVerified={Boolean(factor?.emailVerifiedAt)}
      adminPasskeysEnabled={adminPasskeysEnabled}
      hasAdminPasskey={adminPasskeys.length > 0}
      nativePerimeter={isNativeHubPerimeterEnabled()}
      passkeys={adminPasskeys.map(({ createdAt, lastUsedAt, ...item }) => ({ ...item, createdAt: createdAt.toISOString(), lastUsedAt: lastUsedAt?.toISOString() ?? null }))}
      active={activeElevations.map((item) => ({ ...item, expiresAt: item.expiresAt.toISOString() }))}
      recoveryRequests={recoveryRequests}
      activeSessions={activeSessions}
    />
    <p className="admin-security-account-link"><a href="/account/security">Gerenciar MFA, códigos de recuperação da conta e sessões de login</a></p>
  </main>;
}
