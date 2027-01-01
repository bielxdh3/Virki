import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";

export type GoogleOidcCredentials = {
  clientId: string;
  clientSecret: string;
};

export type GoogleOidcEnvironment = Readonly<Record<string, string | undefined>>;

export type GoogleOidcMetadata = {
  issuer: "https://accounts.google.com";
  authorizationEndpoint: URL;
  tokenEndpoint: URL;
  jwksUri: URL;
};

export type GoogleOidcAuthorizationInput = {
  redirectUri: string;
  state: string;
  nonce: string;
  codeVerifier: string;
};

export type GoogleOidcCodeExchangeInput = {
  code: string;
  redirectUri: string;
  codeVerifier: string;
};

export type GoogleOidcVerificationOptions = {
  now?: Date;
  keySet?: JWTVerifyGetKey;
};

export type GoogleOidcAttemptMaterial = {
  state: string;
  nonce: string;
  codeVerifier: string;
};

const GOOGLE_DISCOVERY_URL = new URL("https://accounts.google.com/.well-known/openid-configuration");
// The attempt cookie ties a Google callback to the browser that started it. In production the
// __Host- prefix (Secure, Path=/, no Domain) keeps it bound to this exact host.
export function getGoogleOidcAttemptCookieName(state: string, env: { NODE_ENV?: string } = process.env): string | null {
  if (!isOpaqueVerifier(state)) return null;
  const stateHash = createHash("sha256").update(state, "ascii").digest("hex");
  return `${env.NODE_ENV === "production" ? "__Host-" : ""}virki_google_oidc_attempt_${stateHash}`;
}

export function getGoogleOidcAttemptCookieOptions(maxAge: number, env: { NODE_ENV?: string } = process.env) {
  return { httpOnly: true, sameSite: "lax" as const, secure: env.NODE_ENV === "production", path: "/", maxAge };
}

const MAX_OIDC_BODY_BYTES = 64 * 1024;
const MAX_DISCOVERY_CACHE_MS = 60 * 60 * 1_000;
const DEFAULT_DISCOVERY_CACHE_MS = 5 * 60 * 1_000;
let cachedMetadata: { value: GoogleOidcMetadata; expiresAt: number } | null = null;
const remoteKeySets = new Map<string, JWTVerifyGetKey>();

async function readBoundedOidcBody(response: Response): Promise<Uint8Array> {
  if (!response.body) throw new Error("OIDC response has no body.");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_OIDC_BODY_BYTES) {
        await reader.cancel("OIDC response exceeds 64 KiB").catch(() => {});
        throw new Error("OIDC response exceeds 64 KiB.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

export function readGoogleOidcCredentials(env: GoogleOidcEnvironment = process.env): GoogleOidcCredentials | null {
  const clientId = env.VIRKI_GOOGLE_OIDC_CLIENT_ID?.trim();
  const clientCredential = env.VIRKI_GOOGLE_OIDC_CLIENT_SECRET?.trim();
  if (!clientId || !clientCredential || clientId.length > 256 || clientCredential.length > 1_024 ||
    /\s/u.test(clientId) || containsAsciiControl(clientId) || containsAsciiControl(clientCredential)) return null;
  return { clientId, clientSecret: clientCredential };
}

export async function readGoogleOidcMetadata(fetcher: typeof fetch = fetch, now = new Date()): Promise<GoogleOidcMetadata> {
  if (fetcher === fetch && cachedMetadata && cachedMetadata.expiresAt > now.getTime()) return cachedMetadata.value;
  try {
    const response = await fetcher(GOOGLE_DISCOVERY_URL, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(5_000)
    });
    if (!response.ok || !isJsonContentType(response.headers.get("content-type"))) throw new Error();
    const contentLength = Number(response.headers.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > MAX_OIDC_BODY_BYTES) throw new Error();
    const responseBody = await readBoundedOidcBody(response);
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(responseBody));
    const metadata = validateGoogleOidcMetadata(value);
    if (fetcher === fetch) {
      cachedMetadata = {
        value: metadata,
        expiresAt: now.getTime() + discoveryCacheLifetime(response.headers.get("cache-control"))
      };
    }
    return metadata;
  } catch {
    throw new Error("Google OIDC provider is unavailable.");
  }
}

export function createGoogleAuthorizationUrl(
  credentials: GoogleOidcCredentials,
  metadata: GoogleOidcMetadata,
  input: GoogleOidcAuthorizationInput
): URL {
  const redirectUri = validateGoogleRedirectUri(input.redirectUri);
  if (!isOpaqueVerifier(input.state) || !isOpaqueVerifier(input.nonce) || !isPkceVerifier(input.codeVerifier)) {
    throw new Error("Google OIDC authorization request is invalid.");
  }
  const codeChallenge = createHash("sha256").update(input.codeVerifier, "ascii").digest("base64url");
  const authorizationUrl = new URL(metadata.authorizationEndpoint.href);
  authorizationUrl.search = "";
  authorizationUrl.searchParams.set("client_id", credentials.clientId);
  authorizationUrl.searchParams.set("redirect_uri", redirectUri.href);
  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("scope", "openid email");
  authorizationUrl.searchParams.set("state", input.state);
  authorizationUrl.searchParams.set("nonce", input.nonce);
  authorizationUrl.searchParams.set("code_challenge", codeChallenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  authorizationUrl.searchParams.set("prompt", "select_account");
  return authorizationUrl;
}

export function createGoogleOidcAttemptMaterial(): GoogleOidcAttemptMaterial {
  return {
    state: randomBytes(32).toString("base64url"),
    nonce: randomBytes(32).toString("base64url"),
    codeVerifier: randomBytes(32).toString("base64url")
  };
}

export function encodeGoogleOidcAttemptCookie(material: GoogleOidcAttemptMaterial): string {
  if (!isOidcAttemptMaterial(material)) throw new Error("Google OIDC browser state is invalid.");
  return Buffer.from(JSON.stringify(material), "utf8").toString("base64url");
}

export function parseGoogleOidcAttemptCookie(value: string | undefined): GoogleOidcAttemptMaterial | null {
  if (!value || value.length > 2_048 || !/^[A-Za-z0-9_-]+$/u.test(value)) return null;
  try {
    const decoded = Buffer.from(value, "base64url");
    if (decoded.toString("base64url") !== value) return null;
    const parsed: unknown = JSON.parse(decoded.toString("utf8"));
    return isOidcAttemptMaterial(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function isOidcAttemptMaterial(value: unknown): value is GoogleOidcAttemptMaterial {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return Object.keys(record).length === 3 && typeof record.state === "string" && typeof record.nonce === "string" &&
    typeof record.codeVerifier === "string" && isOpaqueVerifier(record.state) &&
    isOpaqueVerifier(record.nonce) && isPkceVerifier(record.codeVerifier);
}

export async function exchangeGoogleAuthorizationCode(
  credentials: GoogleOidcCredentials,
  metadata: GoogleOidcMetadata,
  input: GoogleOidcCodeExchangeInput,
  fetcher: typeof fetch = fetch
): Promise<{ idToken: string }> {
  if (!input.code || input.code.length > 4_096 || containsAsciiControlOrSpace(input.code) || !isPkceVerifier(input.codeVerifier)) {
    throw new Error("Google OIDC authorization response is invalid.");
  }
  const redirectUri = validateGoogleRedirectUri(input.redirectUri);
  const body = new URLSearchParams({
    client_id: credentials.clientId,
    code: input.code,
    redirect_uri: redirectUri.href,
    grant_type: "authorization_code",
    code_verifier: input.codeVerifier
  });
  body.set("client_secret", credentials.clientSecret);
  try {
    const response = await fetcher(metadata.tokenEndpoint, {
      method: "POST",
      headers: {
        accept: "application/json",
        "content-type": "application/x-www-form-urlencoded"
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(5_000)
    });
    if (!response.ok || !isJsonContentType(response.headers.get("content-type"))) throw new Error();
    const contentLength = Number(response.headers.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > MAX_OIDC_BODY_BYTES) throw new Error();
    const responseBody = await readBoundedOidcBody(response);
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(responseBody));
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    const idToken = (value as Record<string, unknown>).id_token;
    if (typeof idToken !== "string" || idToken.length > 16_384 || idToken.split(".").length !== 3) throw new Error();
    return { idToken };
  } catch {
    throw new Error("Google OIDC provider is unavailable.");
  }
}

export async function verifyGoogleIdToken(
  idToken: string,
  clientId: string,
  expectedNonce: string,
  metadata: GoogleOidcMetadata,
  options: GoogleOidcVerificationOptions = {}
): Promise<{ issuer: "https://accounts.google.com"; subject: string; email?: string; emailVerified: boolean }> {
  if (!idToken || idToken.length > 16_384 || !expectedNonce || !clientId) throw new Error("Google OIDC identity token is invalid.");
  try {
    const { payload } = await jwtVerify(idToken, options.keySet ?? remoteGoogleKeySet(metadata), {
      algorithms: ["RS256"],
      issuer: ["https://accounts.google.com", "accounts.google.com"],
      audience: clientId,
      requiredClaims: ["iss", "aud", "exp", "iat", "sub", "nonce"],
      maxTokenAge: "10m",
      clockTolerance: 5,
      ...(options.now ? { currentDate: options.now } : {})
    });
    const subject = payload.sub;
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    const email = payload.email;
    const emailVerified = payload.email_verified;
    if (typeof subject !== "string" || !/^[\x21-\x7e]{1,255}$/u.test(subject) ||
      audiences.some((audience) => typeof audience !== "string") ||
      (audiences.length > 1 && payload.azp !== clientId) ||
      (payload.azp !== undefined && payload.azp !== clientId) ||
      typeof payload.nonce !== "string" || !constantTimeStringEqual(payload.nonce, expectedNonce) ||
      (email !== undefined && (typeof email !== "string" || email.length > 320 || containsAsciiControl(email))) ||
      (emailVerified !== undefined && typeof emailVerified !== "boolean")) throw new Error();
    return {
      issuer: "https://accounts.google.com",
      subject,
      ...(typeof email === "string" ? { email } : {}),
      emailVerified: emailVerified === true
    };
  } catch {
    throw new Error("Google OIDC identity token is invalid.");
  }
}

function remoteGoogleKeySet(metadata: GoogleOidcMetadata): JWTVerifyGetKey {
  const uri = metadata.jwksUri.href;
  let resolver = remoteKeySets.get(uri);
  if (!resolver) {
    resolver = createRemoteJWKSet(metadata.jwksUri, { timeoutDuration: 5_000, cooldownDuration: 30_000, cacheMaxAge: 10 * 60 * 1_000 });
    remoteKeySets.set(uri, resolver);
  }
  return resolver;
}

function constantTimeStringEqual(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left, "utf8");
  const rightBytes = Buffer.from(right, "utf8");
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

function validateGoogleRedirectUri(value: string): URL {
  const url = new URL(value);
  const localhostHttp = url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname.toLowerCase());
  if ((url.protocol !== "https:" && !localhostHttp) || url.username || url.password || url.search || url.hash ||
    url.pathname !== "/api/login/google/callback") throw new Error("Google OIDC redirect URI is invalid.");
  return url;
}

function isOpaqueVerifier(value: string): boolean {
  return /^[A-Za-z0-9_-]{43,128}$/u.test(value);
}

function isPkceVerifier(value: string): boolean {
  return /^[A-Za-z0-9._~-]{43,128}$/u.test(value);
}

function validateGoogleOidcMetadata(value: unknown): GoogleOidcMetadata {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
  const record = value as Record<string, unknown>;
  if (record.issuer !== "https://accounts.google.com" ||
    !includesString(record.response_types_supported, "code") ||
    !includesString(record.subject_types_supported, "public") ||
    !includesString(record.scopes_supported, "openid") ||
    !includesString(record.code_challenge_methods_supported, "S256") ||
    !includesString(record.id_token_signing_alg_values_supported, "RS256") ||
    !includesString(record.token_endpoint_auth_methods_supported, "client_secret_post")) throw new Error();
  return {
    issuer: "https://accounts.google.com",
    authorizationEndpoint: googleEndpoint(record.authorization_endpoint, "accounts.google.com"),
    tokenEndpoint: googleEndpoint(record.token_endpoint, "oauth2.googleapis.com"),
    jwksUri: googleEndpoint(record.jwks_uri, "www.googleapis.com")
  };
}

function googleEndpoint(value: unknown, hostname: string): URL {
  if (typeof value !== "string") throw new Error();
  const url = new URL(value);
  if (url.protocol !== "https:" || url.hostname.toLowerCase() !== hostname || url.port ||
    url.username || url.password || url.search || url.hash) throw new Error();
  return url;
}

function includesString(value: unknown, expected: string): boolean {
  return Array.isArray(value) && value.some((entry) => entry === expected);
}

function containsAsciiControl(value: string): boolean {
  return [...value].some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return code <= 0x1f || code === 0x7f;
  });
}

function containsAsciiControlOrSpace(value: string): boolean {
  return [...value].some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return code <= 0x20 || code === 0x7f;
  });
}

function isJsonContentType(value: string | null): boolean {
  if (!value) return false;
  const mediaType = value.split(";", 1)[0]?.trim().toLowerCase();
  return mediaType === "application/json" || Boolean(mediaType?.endsWith("+json"));
}

function discoveryCacheLifetime(value: string | null): number {
  const maxAge = value?.match(/(?:^|,)\s*max-age=(\d+)\s*(?:,|$)/iu)?.[1];
  if (!maxAge) return DEFAULT_DISCOVERY_CACHE_MS;
  const seconds = Number(maxAge);
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return DEFAULT_DISCOVERY_CACHE_MS;
  return Math.min(seconds * 1_000, MAX_DISCOVERY_CACHE_MS);
}
