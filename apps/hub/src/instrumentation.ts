export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { backfillLegacyLoginCeremonySelectors } = await import("@virki/auth/security");
  await backfillLegacyLoginCeremonySelectors();
}
