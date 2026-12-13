import { createHmac } from "node:crypto";

const TOTP_STEP_MILLISECONDS = 30_000;

export function totpAt(secret: string, at = new Date()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes: number[] = [];
  let bits = 0;
  let buffer = 0;
  for (const character of secret) {
    const index = alphabet.indexOf(character);
    if (index < 0) throw new Error("Invalid disposable TOTP seed.");
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
      buffer &= (1 << bits) - 1;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at.getTime() / TOTP_STEP_MILLISECONDS)));
  const mac = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  return String((mac.readUInt32BE(mac[mac.length - 1]! & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

export async function freshTotpCode(secret: string, lastUsedStep: number | null): Promise<string> {
  const currentStep = Math.floor(Date.now() / TOTP_STEP_MILLISECONDS);
  const targetStep = Math.max(currentStep, (lastUsedStep ?? -1) + 1);
  const targetTime = targetStep * TOTP_STEP_MILLISECONDS + 1_000;
  while (Date.now() < targetTime) {
    await new Promise((resolve) => setTimeout(resolve, Math.min(targetTime - Date.now(), 250)));
  }
  return totpAt(secret, new Date(targetTime));
}
