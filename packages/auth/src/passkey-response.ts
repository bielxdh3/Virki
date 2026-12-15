import type { AuthenticationResponseJSON } from "@simplewebauthn/server";

export function isAuthenticationResponseJSON(value: unknown): value is AuthenticationResponseJSON {
  if (!isRecord(value) || value.type !== "public-key" || !isCredentialId(value.id) || !isCredentialId(value.rawId) ||
      !isRecord(value.response) || !isRecord(value.clientExtensionResults)) return false;

  const response = value.response;
  return typeof response.clientDataJSON === "string" &&
    typeof response.authenticatorData === "string" && response.authenticatorData.length > 0 &&
    typeof response.signature === "string" && response.signature.length > 0 &&
    (response.userHandle === undefined || response.userHandle === null || typeof response.userHandle === "string");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isCredentialId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{8,1400}$/u.test(value);
}
