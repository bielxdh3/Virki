import type { RegistrationResponseJSON } from "@simplewebauthn/server";

export function isRegistrationResponseJSON(value: unknown): value is RegistrationResponseJSON {
  if (!isRecord(value) || value.type !== "public-key" || !isRegistrationCredentialId(value.id) || !isRegistrationCredentialId(value.rawId) ||
      !isRecord(value.response) || !isRecord(value.clientExtensionResults) ||
      (value.authenticatorAttachment !== undefined && value.authenticatorAttachment !== null &&
        value.authenticatorAttachment !== "platform" && value.authenticatorAttachment !== "cross-platform")) return false;

  const response = value.response;
  return isBase64UrlString(response.clientDataJSON) && isBase64UrlString(response.attestationObject) &&
    (response.transports === undefined || (Array.isArray(response.transports) && response.transports.every(transport => typeof transport === "string")));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isRegistrationCredentialId(value: unknown): value is string {
  return isBase64UrlString(value) && value.length <= 1400;
}

function isBase64UrlString(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]+={0,2}$/u.test(value);
}
