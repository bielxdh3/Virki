import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";

export function isRegistrationResponseJSON(value: unknown): value is RegistrationResponseJSON {
  if (!isRecord(value) || value.type !== "public-key" || !isRegistrationCredentialId(value.id) || !isRegistrationCredentialId(value.rawId) ||
      !isRecord(value.response) || !isRecord(value.clientExtensionResults) ||
      (value.authenticatorAttachment !== undefined && value.authenticatorAttachment !== null &&
        value.authenticatorAttachment !== "platform" && value.authenticatorAttachment !== "cross-platform")) return false;

  const response = value.response;
  return isBase64UrlString(response.clientDataJSON) && isBase64UrlString(response.attestationObject) &&
    (response.transports === undefined || (Array.isArray(response.transports) && response.transports.every(transport => typeof transport === "string")));
}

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

function isRegistrationCredentialId(value: unknown): value is string {
  return isBase64UrlString(value) && value.length <= 1400;
}

function isBase64UrlString(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]+={0,2}$/u.test(value);
}
