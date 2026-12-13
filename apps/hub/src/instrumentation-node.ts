import { backfillLegacyLoginCeremonySelectors } from "@virki/auth/security";

export async function register() {
  await backfillLegacyLoginCeremonySelectors();
}
