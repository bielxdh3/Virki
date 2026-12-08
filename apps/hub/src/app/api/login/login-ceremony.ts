import {
  startLoginCeremony,
  type LoginCeremonyStart,
  type LoginFactorSelection,
  type RequiredLoginRole
} from "@virki/auth/security";

export type PasswordVerifiedLoginCeremonyInput = {
  userId: string;
  deviceToken: string | undefined;
  locale: "pt-BR";
  now: Date;
  forceFreshProof: boolean;
  expectedRole: RequiredLoginRole;
  trustedClientAddress: string | undefined;
  factorSelection: LoginFactorSelection | undefined;
  verifiedLoginPassword: string;
  proofClock: () => Date;
};

export async function startPasswordVerifiedLoginCeremony(
  input: PasswordVerifiedLoginCeremonyInput,
  starter: typeof startLoginCeremony = startLoginCeremony
): Promise<LoginCeremonyStart> {
  return starter(
    input.userId,
    input.deviceToken,
    input.locale,
    input.now,
    input.forceFreshProof,
    input.expectedRole,
    input.trustedClientAddress,
    input.factorSelection,
    input.verifiedLoginPassword,
    input.proofClock
  );
}
