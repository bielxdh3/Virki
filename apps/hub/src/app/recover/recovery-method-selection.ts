export type RecoveryProof = "EMAIL" | "TOTP" | "PASSKEY" | "RECOVERY_CODE";
export type RecoveryMethodChoice = RecoveryProof | "ADMIN_REVIEW";
export type RecoveryRequestMethod =
  | "PASSKEY_TOTP"
  | "PASSKEY_EMAIL"
  | "TOTP_EMAIL"
  | "EMAIL_RECOVERY_CODE"
  | "PASSKEY_RECOVERY_CODE"
  | "TOTP_RECOVERY_CODE"
  | "EMAIL_ADMIN"
  | "PASSKEY_ADMIN"
  | "TOTP_ADMIN"
  | "RECOVERY_CODE_ADMIN";

// React can omit separate checkbox fields when encoding a nested Client ->
// Server Action call. The hidden method field is reliable and maps server-side
// to exactly two distinct methods; its suffix records restart consent only.
export const RECOVERY_RESTART_METHOD_SUFFIX = ":confirm-restart";

export function parseRecoveryStartMethod(value: unknown): {
  method: RecoveryRequestMethod; confirmedRestart: boolean
} | null {
  if (typeof value !== "string") return null;
  const confirmedRestart = value.endsWith(RECOVERY_RESTART_METHOD_SUFFIX);
  const method = confirmedRestart ? value.slice(0, -RECOVERY_RESTART_METHOD_SUFFIX.length) : value;
  if (!recoveryPolicyFromMethod(method)) return null;
  return { method: method as RecoveryRequestMethod, confirmedRestart };
}

type RecoveryPolicy = { proofs: RecoveryProof[]; adminReview: boolean };

const POLICIES: Record<RecoveryRequestMethod, RecoveryPolicy> = {
  PASSKEY_EMAIL: { proofs: ["PASSKEY", "EMAIL"], adminReview: false },
  TOTP_EMAIL: { proofs: ["TOTP", "EMAIL"], adminReview: false },
  PASSKEY_TOTP: { proofs: ["PASSKEY", "TOTP"], adminReview: false },
  EMAIL_RECOVERY_CODE: { proofs: ["EMAIL", "RECOVERY_CODE"], adminReview: false },
  PASSKEY_RECOVERY_CODE: { proofs: ["PASSKEY", "RECOVERY_CODE"], adminReview: false },
  TOTP_RECOVERY_CODE: { proofs: ["TOTP", "RECOVERY_CODE"], adminReview: false },
  EMAIL_ADMIN: { proofs: ["EMAIL"], adminReview: true },
  PASSKEY_ADMIN: { proofs: ["PASSKEY"], adminReview: true },
  TOTP_ADMIN: { proofs: ["TOTP"], adminReview: true },
  RECOVERY_CODE_ADMIN: { proofs: ["RECOVERY_CODE"], adminReview: true }
};

export function availableRecoveryMethods(
  role: "USER" | "ADMIN", passkeysAvailable: boolean, hasOtherActiveAdmin: boolean
): RecoveryRequestMethod[] {
  const methods: RecoveryRequestMethod[] = ["TOTP_EMAIL"];
  if (role === "USER") methods.push("EMAIL_RECOVERY_CODE", "TOTP_RECOVERY_CODE");
  if (passkeysAvailable) {
    methods.push("PASSKEY_EMAIL", "PASSKEY_TOTP");
    if (role === "USER") methods.push("PASSKEY_RECOVERY_CODE");
  }
  if (hasOtherActiveAdmin) {
    methods.push("EMAIL_ADMIN", "TOTP_ADMIN");
    if (role === "USER") methods.push("RECOVERY_CODE_ADMIN");
  }
  if (passkeysAvailable && hasOtherActiveAdmin) methods.push("PASSKEY_ADMIN");
  return methods;
}

export function recoveryPolicyFromMethod(value: unknown, expectedRole?: "USER" | "ADMIN"): RecoveryPolicy | null {
  if (typeof value !== "string" || !Object.hasOwn(POLICIES, value)) return null;
  const policy = POLICIES[value as RecoveryRequestMethod];
  if (expectedRole === "ADMIN" && policy.proofs.includes("RECOVERY_CODE")) return null;
  return { proofs: [...policy.proofs], adminReview: policy.adminReview };
}

// Reverse only the public, fixed method policies; never trust a caller's
// potentially corrupted intent cookie as the source of this mapping.
export function recoveryMethodFromPolicy(value: RecoveryPolicy): RecoveryRequestMethod | null {
  return (Object.keys(POLICIES) as RecoveryRequestMethod[]).find(method =>
    POLICIES[method].adminReview === value.adminReview &&
    POLICIES[method].proofs.length === value.proofs.length &&
    POLICIES[method].proofs.every(proof => value.proofs.includes(proof))
  ) ?? null;
}

export function recoveryMethodFromChoices(value: unknown): RecoveryRequestMethod | null {
  if (!Array.isArray(value) || value.length !== 2 || new Set(value).size !== 2 ||
      !value.every((choice): choice is RecoveryMethodChoice =>
        choice === "EMAIL" || choice === "TOTP" || choice === "PASSKEY" ||
        choice === "RECOVERY_CODE" || choice === "ADMIN_REVIEW")) return null;
  const choices = value as RecoveryMethodChoice[];
  return (Object.keys(POLICIES) as RecoveryRequestMethod[]).find((method) => {
    const policy = POLICIES[method];
    const requiredChoices: RecoveryMethodChoice[] = [
      ...policy.proofs, ...(policy.adminReview ? ["ADMIN_REVIEW" as const] : [])
    ];
    return requiredChoices.length === 2 && requiredChoices.every((choice) => choices.includes(choice));
  }) ?? null;
}
