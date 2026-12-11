import { backfillLegacyLoginCeremonySelectors } from "@virki/auth/security";
import { prisma } from "@virki/database";

try {
  const count = await backfillLegacyLoginCeremonySelectors(prisma);
  process.stdout.write(`Re-encrypted legacy login selectors: ${count}.\n`);
} catch {
  process.stderr.write("Legacy login selector encryption failed; migration stopped.\n");
  process.exitCode = 1;
} finally {
  await prisma.$disconnect();
}
