import { prisma } from "@virki/database";
import { expectedPasskeyRP } from "@virki/auth/passkeys";
import { isAdminMfaProofSatisfied, isAdminMfaReady } from "./admin-policy";

export async function getAdminMfaState(userId: string) {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: {
    role: true,
    isActive: true,
    accountStatus: true,
    emailVerifiedAt: true,
    totpFactor: { select: { status: true, confirmedAt: true } }
  } });
  if (!user || user.role !== "ADMIN" || !user.isActive || user.accountStatus !== "ACTIVE") return { emailVerified: false, totpActive: false, passkeyActive: false, ready: false };

  let passkeyActive = false;
  if (process.env.VIRKI_PASSKEYS_ENABLED === "true" && process.env.VIRKI_ADMIN_PASSKEYS_ENABLED === "true") {
    try {
      const host = process.env.VIRKI_HUB_HOSTNAME ?? "hub.biel.dev.br";
      const { rpID } = expectedPasskeyRP(process.env, host, "ADMIN");
      passkeyActive = await prisma.passkeyCredential.count({ where: { userId, rpID, revokedAt: null } }) > 0;
    } catch {
      // Invalid staging RP configuration cannot make an ADMIN passkey ready.
    }
  }
  const state = {
    emailVerified: Boolean(user.emailVerifiedAt),
    totpActive: user.totpFactor?.status === "ACTIVE" && Boolean(user.totpFactor.confirmedAt),
    passkeyActive
  };
  return { ...state, ready: isAdminMfaReady(state) };
}

export async function adminMfaReady(userId: string, authenticationMethods?: readonly string[]): Promise<boolean> {
  const state = await getAdminMfaState(userId);
  if (!state.ready) return false;
  if (!authenticationMethods) return true;
  return isAdminMfaProofSatisfied(state, authenticationMethods);
}
