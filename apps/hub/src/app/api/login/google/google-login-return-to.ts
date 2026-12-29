export function isGoogleProjectInteractionReturnTo(value: string, baseUrl: URL): boolean {
  const url = parseReturnTo(value, baseUrl);
  if (!url || !/^\/interaction\/[A-Za-z0-9_-]{8,160}$/u.test(url.pathname) || url.hash) return false;
  const markers = url.searchParams.getAll("virki_auth_request");
  const clients = url.searchParams.getAll("oidc_client_id");
  return markers.length === 1 && /^[A-Za-z0-9._~-]{1,2048}$/u.test(markers[0] ?? "") &&
    clients.length === 1 && /^[\x21-\x7e]{1,256}$/u.test(clients[0] ?? "") &&
    url.searchParams.getAll("virki_login_error").length === 0;
}

export function createGoogleLoginFailureUrl(value: string, baseUrl: URL): URL | null {
  if (!isGoogleProjectInteractionReturnTo(value, baseUrl)) return null;
  const failure = parseReturnTo(value, baseUrl);
  if (!failure) return null;
  failure.searchParams.set("virki_login_error", "google");
  return failure;
}

function parseReturnTo(value: string, baseUrl: URL): URL | null {
  if (!value || value.length > 2_048 || !value.startsWith("/") || value.startsWith("//") || value.includes("\\") ||
    [...value].some((character) => {
      const code = character.codePointAt(0) ?? 0;
      return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
    })) return null;
  try {
    const parsed = new URL(value, baseUrl);
    return parsed.origin === baseUrl.origin ? parsed : null;
  } catch {
    return null;
  }
}
