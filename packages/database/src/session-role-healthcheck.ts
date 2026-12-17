import { prisma } from "./index";

const serviceRoles = new Map([
  ["hub", "virki_hub"],
  ["issuer", "virki_issuer"],
  ["session-cleanup", "virki_session_cleanup"],
]);

async function main() {
  const expectedRole = serviceRoles.get(process.argv[2] ?? "");
  if (!expectedRole) {
    process.stderr.write("Database role healthcheck failed.\n");
    process.exitCode = 1;
    return;
  }

  try {
    const identities = await prisma.$queryRaw<Array<{ current_user: string; session_user: string }>>`
      SELECT current_user AS "current_user", session_user AS "session_user"
    `;
    const identity = identities[0];
    if (identity?.current_user !== expectedRole || identity.session_user !== expectedRole) {
      process.stderr.write("Database session role mismatch.\n");
      process.exitCode = 1;
    }
  } catch {
    process.stderr.write("Database role healthcheck failed.\n");
    process.exitCode = 1;
  } finally {
    try {
      await prisma.$disconnect();
    } catch {
      process.exitCode = 1;
    }
  }
}

void main();
