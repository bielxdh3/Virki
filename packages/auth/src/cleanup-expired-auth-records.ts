import type { Prisma } from "@virki/database";

type CleanupTransaction = Pick<Prisma.TransactionClient,
  "passkeyChallenge" | "deviceChallenge" | "googleOidcAttempt" | "accountRecoveryRequest" | "recoveryEmailRebind" | "trustedDevice" | "securityElevation"
>;

export type ExpiredAuthenticationRecordCounts = {
  passkeyChallenges: number;
  deviceChallenges: number;
  googleOidcAttempts: number;
  accountRecoveryRequests: number;
  recoveryEmailRebinds: number;
  trustedDevices: number;
  securityElevations: number;
};

export async function expireActiveSecurityElevations(
  transaction: Pick<Prisma.TransactionClient, "securityElevation">,
  now: Date
): Promise<number> {
  const result = await transaction.securityElevation.updateMany({
    where: { status: "ACTIVE", manualUntilRevoked: false, expiresAt: { lte: now } },
    data: { status: "EXPIRED" }
  });
  return result.count;
}

export async function deleteExpiredAuthenticationRecords(
  transaction: CleanupTransaction,
  now: Date
): Promise<ExpiredAuthenticationRecordCounts> {
  await expireActiveSecurityElevations(transaction, now);
  const [passkeyChallenges, deviceChallenges, googleOidcAttempts, accountRecoveryRequests, recoveryEmailRebinds, trustedDevices, securityElevations] = await Promise.all([
    transaction.passkeyChallenge.deleteMany({ where: { expiresAt: { lte: now } } }),
    transaction.deviceChallenge.deleteMany({ where: { expiresAt: { lte: now } } }),
    transaction.googleOidcAttempt.deleteMany({ where: { expiresAt: { lte: now } } }),
    transaction.accountRecoveryRequest.deleteMany({ where: { expiresAt: { lte: now } } }),
    transaction.recoveryEmailRebind.deleteMany({ where: { expiresAt: { lte: now } } }),
    transaction.trustedDevice.deleteMany({ where: { rememberedUntil: { lte: now } } }),
    transaction.securityElevation.deleteMany({ where: { expiresAt: { lte: now }, status: { not: "ACTIVE" } } })
  ]);
  return {
    passkeyChallenges: passkeyChallenges.count,
    deviceChallenges: deviceChallenges.count,
    googleOidcAttempts: googleOidcAttempts.count,
    accountRecoveryRequests: accountRecoveryRequests.count,
    recoveryEmailRebinds: recoveryEmailRebinds.count,
    trustedDevices: trustedDevices.count,
    securityElevations: securityElevations.count
  };
}
