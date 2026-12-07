import { prisma } from "@virki/database";
import { cleanupInactiveAuthenticationData } from "./index";
import { runAuthCommand } from "./command-output";

async function main() {
  const { deletedCount } = await cleanupInactiveAuthenticationData();
  console.log(`Deleted inactive sessions: ${deletedCount}`);
}

void runAuthCommand("session-cleanup", main, () => prisma.$disconnect());
