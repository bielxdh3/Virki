import assert from "node:assert/strict";
import test from "node:test";
import { startLoginCeremony, type LoginCeremonyStart, type RequiredLoginRole } from "@virki/auth/security";
import { startPasswordVerifiedLoginCeremony } from "./login-ceremony";

for (const role of ["USER", "ADMIN"] as const satisfies readonly RequiredLoginRole[]) {
  test(`${role} ceremony rechecks the verified login password`, async () => {
    const proofClock = () => new Date("2026-10-03T05:00:01.000Z");
    const input = {
      userId: `${role.toLowerCase()}-1`,
      deviceToken: "D".repeat(43),
      locale: "pt-BR" as const,
      now: new Date("2026-10-03T05:00:00.000Z"),
      forceFreshProof: true,
      expectedRole: role,
      trustedClientAddress: "203.0.113.42",
      factorSelection: "REGISTERED" as const,
      verifiedLoginPassword: "already-verified-password",
      proofClock
    };
    const result: LoginCeremonyStart = {
      kind: "CEREMONY",
      ceremonyId: "C".repeat(43),
      factor: "EMAIL",
      newDevice: false,
      deviceToken: input.deviceToken
    };
    let received: Parameters<typeof startLoginCeremony> | undefined;
    const starter: typeof startLoginCeremony = async (...args) => {
      received = args;
      return result;
    };

    assert.equal(await startPasswordVerifiedLoginCeremony(input, starter), result);
    assert.deepEqual(received, [
      input.userId,
      input.deviceToken,
      input.locale,
      input.now,
      input.forceFreshProof,
      role,
      input.trustedClientAddress,
      input.factorSelection,
      input.verifiedLoginPassword,
      proofClock
    ]);
  });
}
