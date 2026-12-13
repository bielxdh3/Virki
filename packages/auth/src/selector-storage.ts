import { createHash } from "node:crypto";
import { decryptOidcPayload, encryptOidcPayload } from "./oidc-secrets";

export type SelectorStorageEnvironment = {
  VIRKI_OIDC_ADAPTER_KEY?: string;
  VIRKI_OIDC_ADAPTER_KEY_PREVIOUS?: string;
  [key: string]: string | undefined;
};

export class LoginCeremonySelectorError extends Error {
  constructor() {
    super("Login ceremony selector is invalid.");
    this.name = "LoginCeremonySelectorError";
  }
}

export function hashRecoveryRequestKey(requestKey: string): string {
  // Persisted lookup digest for high-entropy opaque selectors, never passwords.
  // Keep the exact digest stable so existing selector rows remain addressable.
  return createHash("sha256").update(requestKey, "utf8").digest("hex");
}

export function encryptLoginCeremonySelector(
  selector: string,
  expectedHash: string,
  env: SelectorStorageEnvironment = process.env
): string {
  if (!isCeremonyId(selector) || hashRecoveryRequestKey(selector) !== expectedHash) {
    throw new LoginCeremonySelectorError();
  }
  try {
    return encryptOidcPayload(selector, env);
  } catch {
    throw new LoginCeremonySelectorError();
  }
}

export function decryptLoginCeremonySelector(
  ciphertext: string,
  expectedHash: string,
  env: SelectorStorageEnvironment = process.env
): string {
  try {
    const selector = decryptOidcPayload(ciphertext, env);
    if (!isCeremonyId(selector) || hashRecoveryRequestKey(selector) !== expectedHash) {
      throw new LoginCeremonySelectorError();
    }
    return selector;
  } catch {
    throw new LoginCeremonySelectorError();
  }
}

function isCeremonyId(value: string): boolean {
  return /^[A-Za-z0-9_-]{24,100}$/u.test(value);
}
